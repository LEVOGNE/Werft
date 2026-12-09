use std::{
    any::Any,
    collections::{BTreeMap, HashMap},
    env,
    ffi::{OsStr, OsString},
    fmt::Write as _,
    fs,
    hash::{DefaultHasher, Hash, Hasher},
    io::{self, BufRead, IsTerminal, Write as _},
    net::SocketAddr,
    os::unix::{ffi::OsStrExt, fs::PermissionsExt},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use axum::{
    Json, Router,
    body::{Body, Bytes},
    extract::{ConnectInfo, DefaultBodyLimit, FromRequestParts, Path as UrlPath, Query, Request, State, rejection::JsonRejection},
    http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header, request::Parts},
    middleware::{self, Next},
    response::{AppendHeaders, IntoResponse, Redirect, Response},
    routing::{MethodRouter, any, delete, get, patch, post},
};
use http_body_util::BodyExt;
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params, types::Value as SqlValue};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use tokio::{
    signal::unix::{SignalKind, signal},
    sync::Semaphore,
};
use tower::ServiceExt;
use tower_http::{
    catch_panic::CatchPanicLayer,
    compression::{
        CompressionLayer,
        predicate::{DefaultPredicate, Predicate, SizeAbove},
    },
    services::{ServeDir, ServeFile},
};

enum Tier<const RANK: u8> {}

trait Part: Sized + 'static {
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

trait Foundation: Part<Level = Tier<1>> {
    const LAYER: &'static str = "Fundament";
}

trait Storage: Part<Level = Tier<2>> {
    const LAYER: &'static str = "Speicher";
}

trait Domain: Part<Level = Tier<3>> {
    const LAYER: &'static str = "Fachbereich";
}

trait Interface: Part<Level = Tier<5>> {
    const LAYER: &'static str = "Schnittstelle";
}

trait Control: Part<Level = Tier<6>> {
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

struct Rule<C: 'static> {
    text: &'static str,
    holds: fn(&C) -> bool,
}

impl<C: 'static> Part for Rule<C> {
    type Level = Tier<1>;
    const NAME: &'static str = "Rule";
}

impl<C: 'static> Foundation for Rule<C> {}

struct Log {
    quelle: String,
    was: String,
    wo: String,
    dauer: String,
    ergebnis: String,
    mehr: String,
}

impl Part for Log {
    type Level = Tier<1>;
    const NAME: &'static str = "Log";
    const RULES: &'static [Rule<Self>] = &[Rule { text: "Kein Schlüssel und kein Token im Protokoll", holds: |log| !Log::verraet(&log.zeile()) }];
}

impl Foundation for Log {}

impl Log {
    const LEER: &'static str = "-";
    const MASKE: &'static str = "***";
    const VERBORGEN: &'static str = "[verborgen]";
    const LAENGE: usize = 200;
    const PRAEFIXE: &'static [&'static str] = &["github_pat_", "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "sk-ant-", "x-access-token:"];
    const ANMELDUNG: &'static [&'static str] = &["authorization:", "basic ", "bearer "];
    const GEHEIME_FELDER: &'static [&'static str] = &["schluessel", "schlüssel", "token", "secret", "geheim", "passw", "authorization", "api_key", "apikey"];
    const MINDESTLAENGE: usize = 8;

    fn starten() {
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

    fn write(source: &str, event: &str, fields: &[(&str, &str)]) {
        let log = Self::neu(source, event, fields);
        let log = if log.broken().is_empty() { log } else { Self::verborgen(source) };
        tracing::info!(quelle = %log.quelle, was = %log.was, wo = %log.wo, dauer = %log.dauer, ergebnis = %log.ergebnis, mehr = %log.mehr, "{}", log.zeile());
    }

    fn neu(source: &str, event: &str, fields: &[(&str, &str)]) -> Self {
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

    fn roh(source: &str, event: &str, fields: &[(&str, &str)]) -> Self {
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

    fn verborgen(source: &str) -> Self {
        Self::roh(&Self::reinigen(source), Self::VERBORGEN, &[])
    }

    fn zeile(&self) -> String {
        format!("{} {} wo={} dauer={} ergebnis={} {}", self.quelle, self.was, self.wo, self.dauer, self.ergebnis, self.mehr)
    }

    fn geheimes_feld(key: &str) -> bool {
        let klein = key.to_lowercase();
        Self::GEHEIME_FELDER.iter().any(|teil| klein.contains(teil))
    }

    fn geheimnisse() -> MutexGuard<'static, Vec<String>> {
        static GEHEIM: Mutex<Vec<String>> = Mutex::new(Vec::new());
        GEHEIM.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn verbergen(geheimnis: &str) {
        if geheimnis.chars().count() < Self::MINDESTLAENGE {
            return;
        }
        let mut geheim = Self::geheimnisse();
        if !geheim.iter().any(|bekannt| bekannt == geheimnis) {
            geheim.push(geheimnis.to_string());
        }
    }

    fn tokenzeichen(zeichen: char) -> bool {
        zeichen.is_ascii_alphanumeric() || "-_.+/=~".contains(zeichen)
    }

    fn treffer(text: &str) -> Option<(usize, usize)> {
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
        [bekannt, praefix, anmeldung, zugang].into_iter().flatten().filter(|(start, ende)| ende > start).min()
    }

    fn wortende(text: &str, ab: usize) -> usize {
        text[ab..].char_indices().find(|(_, zeichen)| !Self::tokenzeichen(*zeichen) && *zeichen != ':').map_or(text.len(), |(stelle, _)| ab + stelle)
    }

    fn anmeldewert(text: &str, nach: usize) -> Option<(usize, usize)> {
        let start = nach + text[nach..].len() - text[nach..].trim_start().len();
        let ende = Self::wortende(text, start);
        let wort = &text[start..ende];
        let schema = ["basic", "bearer", "token"].iter().any(|schema| wort.eq_ignore_ascii_case(schema));
        if schema {
            return Self::anmeldewert(text, ende);
        }
        (ende - start >= Self::MINDESTLAENGE).then_some((start, ende))
    }

    fn zugangsdaten(text: &str) -> Option<(usize, usize)> {
        text.match_indices("://").find_map(|(stelle, schema)| {
            let start = stelle + schema.len();
            let ende = text[start..].find(|zeichen: char| zeichen == '/' || zeichen.is_whitespace()).map_or(text.len(), |weiter| start + weiter);
            text[start..ende].rfind('@').map(|at| (start, start + at)).filter(|(von, bis)| bis > von && &text[*von..*bis] != Self::MASKE)
        })
    }

    fn verraet(text: &str) -> bool {
        Self::treffer(text).is_some()
    }

    fn reinigen(text: &str) -> String {
        let mut rest: String = text.chars().map(|zeichen| if zeichen.is_control() { '?' } else { zeichen }).collect();
        let mut sauber = String::new();
        while let Some((start, ende)) = Self::treffer(&rest) {
            sauber.push_str(&rest[..start]);
            sauber.push_str(Self::MASKE);
            rest.drain(..ende);
        }
        sauber.push_str(&rest);
        sauber.chars().take(Self::LAENGE).collect()
    }
}

struct Command {
    name: String,
    path: String,
    route: MethodRouter,
}

impl Command {
    fn new(name: impl Into<String>, path: impl Into<String>, route: MethodRouter) -> Self {
        Self { name: name.into(), path: path.into(), route }
    }

    fn named(name: &str) -> bool {
        let Some((area, verb)) = name.split_once('.') else { return false };
        area.starts_with(|c: char| c.is_ascii_lowercase())
            && area.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
            && !verb.is_empty()
            && verb.chars().all(|c| c.is_ascii_lowercase())
    }
}

impl Part for Command {
    type Level = Tier<1>;
    const NAME: &'static str = "Command";
    const RULES: &'static [Rule<Self>] =
        &[Rule { text: "Name nach dem Schema bereich.verb", holds: |command| Command::named(&command.name) }, Rule { text: "Pfad beginnt mit /", holds: |command| command.path.starts_with('/') }];
}

impl Foundation for Command {}

struct Settings {
    production: bool,
    host: String,
    port: u16,
    static_dir: PathBuf,
    database: PathBuf,
    proxy: bool,
    rate: u32,
}

impl Settings {
    const BODY_LIMIT: usize = 2 * 1024 * 1024;
    const SESSION_SECONDS: i64 = 14 * 24 * 3600;

    fn from_env() -> Result<Self, String> {
        let production = env::var("APP_ENV").unwrap_or_default().trim().eq_ignore_ascii_case("production");
        let port =
            env::var("APP_PORT").unwrap_or_else(|_| "8000".into()).trim().parse::<u16>().ok().filter(|port| *port != 0).ok_or_else(|| "APP_PORT muss eine Zahl von 1 bis 65535 sein.".to_string())?;
        let rate = env::var("APP_RATE").unwrap_or_else(|_| "300".into()).trim().parse::<u32>().ok().filter(|rate| *rate >= 1).ok_or_else(|| "APP_RATE muss eine Zahl ab 1 sein.".to_string())?;
        let static_dir = PathBuf::from(env::var("APP_STATIC").unwrap_or_else(|_| "static".into()));
        if !static_dir.join("index.html").is_file() {
            return Err(format!("Statischer Ordner ohne index.html: {}", static_dir.display()));
        }
        let proxy = env::var("APP_PROXY").unwrap_or_default().trim().to_lowercase();
        Ok(Self {
            production,
            host: env::var("APP_HOST").unwrap_or_else(|_| "127.0.0.1".into()).trim().to_string(),
            port,
            static_dir,
            database: PathBuf::from(env::var("APP_DB").unwrap_or_else(|_| "daten.sqlite".into())),
            proxy: matches!(proxy.as_str(), "1" | "true" | "ja"),
            rate,
        })
    }

    fn csrf_cookie(&self) -> &'static str {
        if self.production { "__Host-csrf" } else { "csrf" }
    }

    fn session_cookie(&self) -> &'static str {
        if self.production { "__Host-session" } else { "session" }
    }
}

struct Problem {
    status: StatusCode,
    code: &'static str,
    message: &'static str,
    fields: BTreeMap<String, String>,
    retry: Option<u64>,
}

impl Problem {
    fn new(status: StatusCode, code: &'static str, message: &'static str) -> Self {
        Self { status, code, message, fields: BTreeMap::new(), retry: None }
    }

    fn validation(field: &str, message: &str) -> Self {
        Self::fields(BTreeMap::from([(field.to_string(), message.to_string())]))
    }

    fn fields(fields: BTreeMap<String, String>) -> Self {
        Self { fields, ..Self::new(StatusCode::UNPROCESSABLE_ENTITY, "validation", "Bitte Eingaben prüfen.") }
    }

    fn not_found() -> Self {
        Self::new(StatusCode::NOT_FOUND, "not_found", "Nicht gefunden.")
    }

    fn unauthorized() -> Self {
        Self::new(StatusCode::UNAUTHORIZED, "unauthorized", "Bitte anmelden.")
    }

    fn forbidden() -> Self {
        Self::new(StatusCode::FORBIDDEN, "forbidden", "Keine Berechtigung.")
    }

    fn too_many(message: &'static str, retry: u64) -> Self {
        Self { retry: Some(retry), ..Self::new(StatusCode::TOO_MANY_REQUESTS, "too_many", message) }
    }

    fn internal() -> Self {
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, "internal", "Interner Fehler. Bitte später erneut versuchen.")
    }

    fn too_large() -> Self {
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

struct SecurityLog;

impl SecurityLog {
    fn event(name: &str, fields: &[(&str, &str)]) {
        Log::write("sicherheit", name, fields);
    }
}

struct Secret;

impl Secret {
    fn hex(bytes: &[u8]) -> String {
        let mut text = String::with_capacity(bytes.len() * 2);
        for byte in bytes {
            let _ = write!(text, "{byte:02x}");
        }
        text
    }

    fn base64(bytes: &[u8]) -> String {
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

    fn unhex(text: &str) -> Option<Vec<u8>> {
        if !text.len().is_multiple_of(2) || !text.is_ascii() {
            return None;
        }
        (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).ok()).collect()
    }

    fn random(length: usize) -> Option<Vec<u8>> {
        let mut bytes = vec![0u8; length];
        getrandom::fill(&mut bytes).ok()?;
        Some(bytes)
    }

    fn token() -> Option<String> {
        Self::random(32).map(|bytes| Self::hex(&bytes))
    }

    fn digest(text: &str) -> String {
        Self::hex(&Sha256::digest(text.as_bytes()))
    }

    fn equal(left: &[u8], right: &[u8]) -> bool {
        left.len() == right.len() && left.iter().zip(right).fold(0u8, |acc, (a, b)| acc | (a ^ b)) == 0
    }
}

struct Cookies;

impl Cookies {
    fn get(headers: &HeaderMap, name: &str) -> Option<String> {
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

struct Client;

impl Client {
    fn ip(headers: &HeaderMap, address: Option<&ConnectInfo<SocketAddr>>, proxy: bool) -> String {
        if proxy
            && let Some(forwarded) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok())
            && let Some(last) = forwarded.rsplit(',').next().map(str::trim).filter(|last| !last.is_empty())
        {
            return last.to_string();
        }
        address.map_or_else(|| "unbekannt".to_string(), |ConnectInfo(address)| address.ip().to_string())
    }
}

struct Throttle {
    limit: u32,
    window: Duration,
    entries: Mutex<HashMap<String, (Instant, u32)>>,
}

impl Throttle {
    const SIZE: usize = 10_000;

    fn new(limit: u32, seconds: u64) -> Self {
        Self { limit, window: Duration::from_secs(seconds), entries: Mutex::new(HashMap::new()) }
    }

    fn remaining(&self, start: Instant, now: Instant) -> u64 {
        ((start + self.window).saturating_duration_since(now).as_secs_f64().ceil() as u64).max(1)
    }

    fn entries(&self) -> MutexGuard<'_, HashMap<String, (Instant, u32)>> {
        self.entries.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn current(&self, entries: &mut HashMap<String, (Instant, u32)>, key: &str, now: Instant) -> (Instant, u32) {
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

    fn take(&self, key: &str) -> u64 {
        let mut entries = self.entries();
        let now = Instant::now();
        let (start, count) = self.current(&mut entries, key, now);
        if count >= self.limit {
            return self.remaining(start, now);
        }
        entries.insert(key.to_string(), (start, count + 1));
        0
    }

    fn give(&self, key: &str) {
        let mut entries = self.entries();
        if let Some(entry) = entries.get_mut(key)
            && entry.1 > 1
        {
            entry.1 -= 1;
        } else {
            entries.remove(key);
        }
    }

    fn hit(&self, key: &str) -> (u64, bool) {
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

    fn clear(&self, key: &str) {
        self.entries().remove(key);
    }
}

struct Passwords;

impl Passwords {
    const COST: u8 = 17;
    const BLOCKS: u32 = 8;
    const LANES: u32 = 1;
    const LENGTH: usize = 32;
    const MINIMUM: usize = 10;
    const PARALLEL: usize = 4;

    fn derive(password: &str, salt: &[u8], cost: u8, blocks: u32, lanes: u32, length: usize) -> Option<Vec<u8>> {
        let params = scrypt::Params::new(cost, blocks, lanes).ok()?;
        let mut output = vec![0u8; length];
        scrypt::scrypt(password.as_bytes(), salt, &params, &mut output).ok()?;
        Some(output)
    }

    fn hash(password: &str) -> Option<String> {
        let salt = Secret::random(16)?;
        let digest = Self::derive(password, &salt, Self::COST, Self::BLOCKS, Self::LANES, Self::LENGTH)?;
        Some(format!("scrypt${}${}${}${}${}", Self::COST, Self::BLOCKS, Self::LANES, Secret::hex(&salt), Secret::hex(&digest)))
    }

    fn verify(password: &str, stored: &str) -> bool {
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

    async fn gated<T: Send + 'static>(job: impl FnOnce() -> T + Send + 'static) -> Option<T> {
        static GATE: Semaphore = Semaphore::const_new(Passwords::PARALLEL);
        let permit = GATE.acquire().await.ok()?;
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            job()
        })
        .await
        .ok()
    }

    async fn check(password: String, stored: String) -> bool {
        Self::gated(move || Self::verify(&password, &stored)).await.unwrap_or(false)
    }

    async fn make(password: String) -> Result<String, Problem> {
        Self::gated(move || Self::hash(&password)).await.flatten().ok_or_else(Problem::internal)
    }
}

struct Input {
    body: Map<String, Value>,
    fields: BTreeMap<String, String>,
}

impl Input {
    const ROLES: &'static [&'static str] = &["admin", "user"];

    fn read(payload: Result<Json<Value>, JsonRejection>) -> Result<Self, Problem> {
        match payload {
            Ok(Json(Value::Object(body))) => Ok(Self { body, fields: BTreeMap::new() }),
            Ok(_) => Err(Problem::validation("_", "Ungültiger Wert.")),
            Err(rejection) if rejection.status() == StatusCode::PAYLOAD_TOO_LARGE => Err(Problem::too_large()),
            Err(JsonRejection::JsonSyntaxError(_)) => Err(Problem::validation("_", "Ungültige Daten.")),
            Err(_) => Err(Problem::validation("_", "Ungültiger Wert.")),
        }
    }

    fn id(text: &str) -> i64 {
        if text.is_empty() || text.len() > 18 || !text.bytes().all(|b| b.is_ascii_digit()) {
            return 0;
        }
        text.parse().unwrap_or(0)
    }

    fn fail(&mut self, field: &str, message: &str) {
        self.fields.entry(field.to_string()).or_insert_with(|| message.to_string());
    }

    fn present(&self, field: &str) -> bool {
        !matches!(self.body.get(field), None | Some(Value::Null))
    }

    fn string(&mut self, field: &str, max: usize, trim: bool) -> String {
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

    fn text(&mut self, field: &str, max: usize) -> String {
        self.string(field, max, true)
    }

    fn secret(&mut self, field: &str, max: usize) -> String {
        self.string(field, max, false)
    }

    fn password(&mut self, field: &str) -> String {
        let password = self.secret(field, 200);
        if !password.is_empty() && password.chars().count() < Passwords::MINIMUM {
            self.fail(field, &format!("Mindestens {} Zeichen.", Passwords::MINIMUM));
        }
        password
    }

    fn mail(text: &str) -> Option<String> {
        let email = text.trim().to_lowercase();
        let (local, domain) = email.split_once('@').unwrap_or(("", ""));
        let dotted = domain.trim_matches('.').contains('.') && !domain.starts_with('.') && !domain.ends_with('.');
        if email.matches('@').count() != 1 || local.is_empty() || !dotted || email.chars().any(char::is_whitespace) {
            return None;
        }
        Some(email)
    }

    fn email(&mut self, field: &str) -> String {
        let email = self.text(field, 254);
        if email.is_empty() {
            return email;
        }
        Self::mail(&email).unwrap_or_else(|| {
            self.fail(field, "Bitte gültige E-Mail-Adresse.");
            email.to_lowercase()
        })
    }

    fn choice(&mut self, field: &str, options: &[&str]) -> String {
        match self.body.get(field) {
            None => self.fail(field, "Pflichtfeld."),
            Some(Value::String(value)) if options.contains(&value.as_str()) => return value.clone(),
            Some(_) => self.fail(field, "Ungültiger Wert."),
        }
        String::new()
    }

    fn maybe<T>(&mut self, field: &str, read: impl FnOnce(&mut Self) -> T) -> Option<T> {
        if self.present(field) { Some(read(self)) } else { None }
    }

    fn flag(&mut self, field: &str) -> Option<bool> {
        match self.body.get(field) {
            None | Some(Value::Null) => None,
            Some(Value::Bool(value)) => Some(*value),
            Some(_) => {
                self.fail(field, "Ja oder Nein erwartet.");
                None
            }
        }
    }

    fn done(self) -> Result<(), Problem> {
        if self.fields.is_empty() { Ok(()) } else { Err(Problem::fields(self.fields)) }
    }
}

struct Number;

impl Number {
    fn clean(value: Option<f64>) -> Value {
        match value {
            None => Value::Null,
            Some(number) if number.fract() == 0.0 && number.abs() < 1e15 => json!(number as i64),
            Some(number) => json!(number),
        }
    }

    fn text(value: f64) -> String {
        Self::clean(Some(value)).to_string().replace('.', ",")
    }
}

struct Ort {
    heim: PathBuf,
    port: u16,
    code: PathBuf,
}

#[cfg_attr(not(test), expect(dead_code))]
impl Ort {
    const STANDARDHEIM: &'static str = "/srv/pruef";
    const STANDARDPORT: u16 = 443;
    const PRUEF: &'static str = "/srv/pruef";
    const SEITENHEIM: &'static str = "/srv/seite";
    const FREIGABEHEIM: &'static str = "/srv/freigabe";
    const AUFTRAG: &'static str = "/srv/auftrag";
    const PROJEKTE: &'static str = "/srv/pruef/projekte";
    const STRECKE: &'static str = "/srv/pruef/strecke";
    const BERICHTE: &'static str = "/srv/pruef/berichte";
    const KI: &'static str = "/srv/pruef/ki";
    const CLAUDE: &'static str = "/usr/local/lib/strecke/claude";
    const ZUSTAND: &'static str = "/srv/pruef/strecke/zustand.json";
    const WARTESCHLANGE: &'static str = "/srv/pruef/strecke/warteschlange.json";
    const REGELN: &'static str = "/srv/pruef/strecke/regeln";
    const MOMENT: &'static str = "/srv/pruef/strecke/moment";
    const ROADMAP: &'static str = "/srv/pruef/strecke/roadmap";
    const SPERRE: &'static str = "/srv/pruef/strecke/lauf.lock";
    const ANTHROPIC_SPERRE: &'static str = "/srv/pruef/strecke/anthropic-sperre.json";
    const TLS: &'static str = "/srv/seite/tls";
    const ANWEISUNGEN: &'static str = "/srv/seite/anweisungen.json";
    const VORSCHLAEGE: &'static str = "/srv/auftrag/vorschlag";
    const ENTSCHEIDUNGEN: &'static str = "/srv/auftrag/entscheidung";
    const WUENSCHE: &'static str = "/srv/auftrag/wunsch";
    const AKTUALISIERUNG: &'static str = "/srv/auftrag/aktualisierung";
    const PAKETE: &'static str = "/srv/auftrag/pakete";
    const VORSCHAUBRIEFE: &'static str = "/srv/auftrag/vorschau";
    const VORSCHAU: &'static str = "/srv/vorschau";
    const VORSCHAUSTAND: &'static str = "/srv/vorschau/werft/stand.json";
    const SCHLUESSELBRIEFE: &'static str = "/srv/auftrag/schluessel";
    const TRESORSTAND: &'static str = "/srv/auftrag/tresor.json";
    const CONSOLE: &'static str = "/srv/auftrag/console.json";
    const PROJEKTLISTE: &'static str = "/srv/seite/projekte.json";
    const STAND: &'static str = "/srv/auftrag/stand.json";
    const ARBEIT: &'static str = "/srv/freigabe/arbeit";
    const TRESOR: &'static str = "/srv/freigabe/.config/freigabe";
    const EINSTELLUNGEN: &'static str = "/etc/werft/einstellungen.json";
    const PROGRAMM: &'static str = "/opt/strecke";
    const PROGRAMM_NEU: &'static str = "/opt/strecke.neu";
    const PROGRAMM_ALT: &'static str = "/opt/strecke.alt";
    const TAGEBUECHER: &'static [(&'static str, &'static str)] =
        &[(Self::PRUEF, "/srv/pruef/strecke/tagebuch.jsonl"), (Self::SEITENHEIM, "/srv/seite/tagebuch.jsonl"), (Self::FREIGABEHEIM, "/srv/auftrag/tagebuch.jsonl")];
    const KASSE: &'static str = "/srv/pruef/strecke/ki-kasse.json";
    const KASSEN: &'static [(&'static str, &'static str)] = &[(Self::PRUEF, Self::KASSE), (Self::SEITENHEIM, "/srv/seite/ki-kasse.json")];

    fn umgebung() -> Result<Self, String> {
        let code = env::current_exe().and_then(fs::canonicalize).ok().and_then(|programm| programm.parent().map(Path::to_path_buf)).unwrap_or_else(|| PathBuf::from(Self::PROGRAMM));
        Self::aus(env::var_os("HOME"), env::var_os("WERFT_PORT"), code)
    }

    fn aus(heim: Option<OsString>, port: Option<OsString>, code: PathBuf) -> Result<Self, String> {
        let heim = match heim {
            None => PathBuf::from(Self::STANDARDHEIM),
            Some(heim) if heim.is_empty() => PathBuf::from("."),
            Some(heim) => PathBuf::from(heim),
        };
        let port = match port {
            None => Self::STANDARDPORT,
            Some(roh) => roh.to_str().and_then(|text| text.trim().parse().ok()).ok_or_else(|| format!("WERFT_PORT ist keine gültige Portnummer: {}", roh.to_string_lossy()))?,
        };
        Ok(Self { heim, port, code })
    }

    fn fest(pfad: &'static str) -> &'static Path {
        Path::new(pfad)
    }

    fn heim(&self) -> &Path {
        &self.heim
    }

    fn port(&self) -> u16 {
        self.port
    }

    fn code(&self) -> &Path {
        &self.code
    }

    fn seite(&self) -> PathBuf {
        self.code.join("seite")
    }

    fn ntfy(&self) -> PathBuf {
        self.heim.join(".config").join("ntfy.conf")
    }

    fn schluessel(&self) -> PathBuf {
        self.heim.join(".config").join("pruef").join("anthropic-key")
    }

    fn tagebuch(&self) -> Option<&'static Path> {
        self.zugeordnet(Self::TAGEBUECHER)
    }

    fn kasse(&self) -> &'static Path {
        self.zugeordnet(Self::KASSEN).unwrap_or(Self::fest(Self::KASSE))
    }

    fn zugeordnet(&self, tafel: &'static [(&'static str, &'static str)]) -> Option<&'static Path> {
        tafel.iter().find(|(heim, _)| self.heim == Path::new(heim)).map(|(_, datei)| Self::fest(datei))
    }
}

struct Uhr;

#[cfg_attr(not(test), expect(dead_code))]
impl Uhr {
    const LEER: &'static str = "–";
    const TAG: i64 = 86_400;
    const WINTERZEIT: i64 = 3_600;
    const SOMMERZEIT: i64 = 7_200;
    const WECHSELSTUNDE: i64 = 3_600;
    const ERSTE: i64 = -62_135_596_800;
    const LETZTE: i64 = 253_402_300_799;
    const REGEL_SEIT: i64 = 1981;
    const EU_REGEL_SEIT: i64 = 1996;

    fn jetzt() -> f64 {
        SystemTime::now().duration_since(UNIX_EPOCH).map_or(0.0, |zeit| zeit.as_secs_f64())
    }

    fn text(sekunden: f64) -> String {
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

    fn stempel(sekunden: i64) -> String {
        let (jahr, monat, tag, rest) = Self::ortszeit(sekunden.clamp(Self::ERSTE, Self::LETZTE));
        format!("{jahr:04}{monat:02}{tag:02}-{:02}{:02}{:02}", rest / 3_600, rest % 3_600 / 60, rest % 60)
    }

    fn minute(sekunden: f64) -> String {
        let ganz = if sekunden.is_finite() { sekunden.floor() as i64 } else { 0 };
        let (jahr, monat, tag, rest) = Self::ortszeit(ganz.clamp(Self::ERSTE, Self::LETZTE));
        format!("{jahr:04}-{monat:02}-{tag:02}T{:02}:{:02}", rest / 3_600, rest % 3_600 / 60)
    }

    fn ortszeit(utc: i64) -> (i64, i64, i64, i64) {
        let lokal = utc + Self::versatz(utc);
        let (jahr, monat, tag) = Self::datum(lokal.div_euclid(Self::TAG));
        (jahr, monat, tag, lokal.rem_euclid(Self::TAG))
    }

    fn ortstag(utc: i64) -> i64 {
        let utc = utc.clamp(Self::ERSTE, Self::LETZTE);
        (utc + Self::versatz(utc)).div_euclid(Self::TAG)
    }

    fn tagtext(tage: i64) -> String {
        let (jahr, monat, tag) = Self::datum(tage);
        format!("{jahr:04}-{monat:02}-{tag:02}")
    }

    fn monattext(tage: i64) -> String {
        let (jahr, monat, _) = Self::datum(tage);
        format!("{jahr:04}-{monat:02}")
    }

    fn monatsanfang(tage: i64) -> i64 {
        let (jahr, monat, _) = Self::datum(tage);
        Self::tage(jahr, monat, 1)
    }

    fn naechster_monat(tage: i64) -> i64 {
        let (jahr, monat, _) = Self::datum(tage);
        Self::tage(jahr, monat + 1, 1)
    }

    fn mitternacht(tage: i64) -> i64 {
        let lokal = tage.clamp(Self::ERSTE.div_euclid(Self::TAG), Self::LETZTE.div_euclid(Self::TAG)) * Self::TAG;
        [Self::WINTERZEIT, Self::SOMMERZEIT].into_iter().map(|versatz| lokal - versatz).find(|utc| lokal - Self::versatz(*utc) == *utc).unwrap_or(lokal - Self::WINTERZEIT)
    }

    fn utc_text(sekunden: i64) -> String {
        let sekunden = sekunden.clamp(Self::ERSTE, Self::LETZTE);
        let (jahr, monat, tag) = Self::datum(sekunden.div_euclid(Self::TAG));
        let rest = sekunden.rem_euclid(Self::TAG);
        format!("{jahr:04}-{monat:02}-{tag:02}T{:02}:{:02}:{:02}Z", rest / 3_600, rest % 3_600 / 60, rest % 60)
    }

    fn wochentag(tage: i64) -> i64 {
        (tage + 3).rem_euclid(7)
    }

    fn dauer(sekunden: i64) -> String {
        match sekunden {
            ..120 => format!("{sekunden} s"),
            120..7_200 => format!("{} min", sekunden / 60),
            7_200..172_800 => format!("{} h", sekunden / 3_600),
            _ => format!("{} Tage", sekunden / Self::TAG),
        }
    }

    fn versatz(utc: i64) -> i64 {
        if Self::sommer(utc) { Self::SOMMERZEIT } else { Self::WINTERZEIT }
    }

    fn sommer(utc: i64) -> bool {
        let (jahr, _, _) = Self::datum(utc.div_euclid(Self::TAG));
        if jahr < Self::REGEL_SEIT {
            return false;
        }
        let ende = if jahr >= Self::EU_REGEL_SEIT { 10 } else { 9 };
        let beginn = Self::letzter_sonntag(jahr, 3) * Self::TAG + Self::WECHSELSTUNDE;
        let schluss = Self::letzter_sonntag(jahr, ende) * Self::TAG + Self::WECHSELSTUNDE;
        (beginn..schluss).contains(&utc)
    }

    fn letzter_sonntag(jahr: i64, monat: i64) -> i64 {
        let letzter = Self::tage(jahr, monat + 1, 1) - 1;
        letzter - (letzter + 4).rem_euclid(7)
    }

    fn tage(jahr: i64, monat: i64, tag: i64) -> i64 {
        let jahr = if monat <= 2 { jahr - 1 } else { jahr };
        let aera = jahr.div_euclid(400);
        let im_zyklus = jahr - aera * 400;
        let im_jahr = (153 * ((monat + 9) % 12) + 2) / 5 + tag - 1;
        aera * 146_097 + im_zyklus * 365 + im_zyklus / 4 - im_zyklus / 100 + im_jahr - 719_468
    }

    fn datum(tage: i64) -> (i64, i64, i64) {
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
enum JsonWert {
    Nichts,
    Wahrheit(bool),
    Ganz(String),
    Komma(f64),
    Text(String),
    Liste(Vec<JsonWert>),
    Tafel(Vec<(String, JsonWert)>),
}

impl JsonWert {
    fn feld(&self, name: &str) -> Option<&JsonWert> {
        match self {
            Self::Tafel(paare) => paare.iter().find(|(vorhanden, _)| vorhanden == name).map(|(_, wert)| wert),
            _ => None,
        }
    }

    fn feld_mut(&mut self, name: &str) -> Option<&mut JsonWert> {
        match self {
            Self::Tafel(paare) => paare.iter_mut().find(|(vorhanden, _)| vorhanden == name).map(|(_, wert)| wert),
            _ => None,
        }
    }

    fn setzen(&mut self, name: &str, wert: JsonWert) {
        let Self::Tafel(paare) = self else { return };
        match paare.iter_mut().find(|(vorhanden, _)| vorhanden == name) {
            Some(paar) => paar.1 = wert,
            None => paare.push((name.to_owned(), wert)),
        }
    }
}

struct JsonLeser {
    text: String,
    stelle: usize,
    tiefe: usize,
}

impl JsonLeser {
    const TIEFE: usize = 500;
    const STELLEN: usize = 4_300;

    fn datei_tafel<P: Part>(datei: &Path) -> Option<Vec<(String, JsonWert)>> {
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

    fn lesen(roh: &[u8]) -> Result<JsonWert, String> {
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

    fn fehler(&self, was: &str) -> String {
        format!("{was} an Byte {}", self.stelle)
    }

    fn byte(&self) -> Option<u8> {
        self.text.as_bytes().get(self.stelle).copied()
    }

    fn rest(&self) -> &[u8] {
        self.text.as_bytes().get(self.stelle..).unwrap_or_default()
    }

    fn leer(&mut self) {
        while matches!(self.byte(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.stelle += 1;
        }
    }

    fn erwarten(&mut self, zeichen: u8, was: &str) -> Result<(), String> {
        if self.byte() != Some(zeichen) {
            return Err(self.fehler(was));
        }
        self.stelle += 1;
        Ok(())
    }

    fn wert(&mut self) -> Result<JsonWert, String> {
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

    fn wort(&mut self, wort: &str, wert: JsonWert) -> Result<JsonWert, String> {
        if !self.rest().starts_with(wort.as_bytes()) {
            return Err(self.fehler("Wert erwartet"));
        }
        self.stelle += wort.len();
        Ok(wert)
    }

    fn tiefer(&mut self, teil: fn(&mut Self) -> Result<JsonWert, String>) -> Result<JsonWert, String> {
        if self.tiefe >= Self::TIEFE {
            return Err(self.fehler("Zu tief verschachtelt"));
        }
        self.tiefe += 1;
        let wert = teil(self);
        self.tiefe -= 1;
        wert
    }

    fn liste(&mut self) -> Result<JsonWert, String> {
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

    fn tafel(&mut self) -> Result<JsonWert, String> {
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

    fn ziffern(&mut self) -> usize {
        let anfang = self.stelle;
        while matches!(self.byte(), Some(b'0'..=b'9')) {
            self.stelle += 1;
        }
        self.stelle - anfang
    }

    fn zahl(&mut self) -> Result<JsonWert, String> {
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

    fn zeichenkette(&mut self) -> Result<String, String> {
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

    fn flucht(&mut self) -> Result<char, String> {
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

    fn einheit(&mut self) -> Result<char, String> {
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

    fn hex(&mut self) -> Result<u32, String> {
        self.stelle += 1;
        let ziffern = self.rest().get(..4).filter(|ziffern| ziffern.iter().all(u8::is_ascii_hexdigit)).ok_or_else(|| self.fehler("Vier Hex-Ziffern erwartet"))?;
        let wert = ziffern.iter().fold(0, |summe, &ziffer| summe * 16 + char::from(ziffer).to_digit(16).unwrap_or(0));
        self.stelle += 4;
        Ok(wert)
    }
}

#[derive(Clone, Copy)]
struct JsonSchreiber {
    einzug: Option<usize>,
    ascii: bool,
}

#[cfg_attr(not(test), expect(dead_code))]
impl JsonSchreiber {
    const DATEI: Self = Self { einzug: Some(1), ascii: false };
    const ZEILE: Self = Self { einzug: None, ascii: false };
    const KASSE: Self = Self { einzug: Some(1), ascii: true };
    const ANFRAGE: Self = Self { einzug: None, ascii: true };
    const WECHSEL: i32 = 16;

    fn text(self, wert: &JsonWert) -> String {
        let mut aus = String::new();
        self.wert(&mut aus, wert, 0);
        aus
    }

    fn ablegen(self, ziel: &Path, wert: &JsonWert) -> io::Result<()> {
        self.ablegen_mit(ziel, wert, None)
    }

    fn ablegen_mit(self, ziel: &Path, wert: &JsonWert, recht: Option<u32>) -> io::Result<()> {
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

    fn anhaengen(ziel: &Path, wert: &JsonWert) -> io::Result<()> {
        let mut zeile = Self::ZEILE.text(wert);
        zeile.push('\n');
        fs::OpenOptions::new().create(true).append(true).open(ziel)?.write_all(zeile.as_bytes())
    }

    fn wert(self, aus: &mut String, wert: &JsonWert, ebene: usize) {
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

    fn folge<T>(self, aus: &mut String, klammern: [char; 2], teile: &[T], ebene: usize, teil: impl Fn(Self, &mut String, &T, usize)) {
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

    fn zeile(self, aus: &mut String, ebene: usize) {
        if let Some(breite) = self.einzug {
            aus.push('\n');
            aus.extend(std::iter::repeat_n(' ', breite.saturating_mul(ebene)));
        }
    }

    fn zeichenkette(self, aus: &mut String, text: &str) {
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

    fn komma(aus: &mut String, zahl: f64) {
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

    fn ziffern(aus: &mut String, mantisse: &str, hoch: i32) {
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
struct Netz {
    breite: u8,
    zahl: u128,
    laenge: u8,
}

impl Netz {
    const V4: u8 = 32;
    const V6: u8 = 128;
    const GRUPPEN: usize = 8;
    const ZEICHEN_V6: usize = 45;

    fn adresse(text: &str) -> Option<Self> {
        Self::v4(text).map(|zahl| Self::neu(Self::V4, u128::from(zahl), Self::V4)).or_else(|| Self::v6_adresse(text).map(|zahl| Self::neu(Self::V6, zahl, Self::V6)))
    }

    fn cidr(text: &str) -> Option<Self> {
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

    fn neu(breite: u8, zahl: u128, laenge: u8) -> Self {
        let netz = Self { breite, zahl: 0, laenge: laenge.min(breite) };
        Self { zahl: zahl & netz.maske(), ..netz }
    }

    fn maske(&self) -> u128 {
        let alle = u128::MAX.checked_shr(u32::from(Self::V6.saturating_sub(self.breite))).unwrap_or(0);
        u128::MAX.checked_shl(u32::from(self.breite.saturating_sub(self.laenge))).unwrap_or(0) & alle
    }

    fn v4_text(&self) -> Option<String> {
        let zahl = u32::try_from(self.zahl).ok().filter(|_| self.breite == Self::V4)?;
        let [a, b, c, d] = zahl.to_be_bytes();
        Some(format!("{a}.{b}.{c}.{d}/{}", self.laenge))
    }

    #[cfg_attr(not(test), expect(dead_code))]
    fn enthaelt(&self, adresse: &Self) -> bool {
        self.breite == adresse.breite && adresse.zahl & self.maske() == self.zahl
    }

    fn v4(text: &str) -> Option<u32> {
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

    fn v6_adresse(text: &str) -> Option<u128> {
        if text.contains('/') {
            return None;
        }
        match text.split_once('%') {
            None => Self::v6(text),
            Some((adresse, bereich)) if !bereich.is_empty() && !bereich.contains('%') => Self::v6(adresse),
            Some(_) => None,
        }
    }

    fn v6(text: &str) -> Option<u128> {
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

    fn gruppe(text: &str) -> Option<Option<u16>> {
        match text.len() {
            0 => Some(None),
            1..=4 if text.bytes().all(|byte| byte.is_ascii_hexdigit()) => u16::from_str_radix(text, 16).ok().map(Some),
            _ => None,
        }
    }

    fn praefix(text: &str, breite: u8) -> Option<u8> {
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

    fn v4_maske(text: &str) -> Option<u8> {
        let zahl = Self::v4(text)?;
        [zahl, !zahl].into_iter().find(|maske| maske.leading_ones() + maske.trailing_zeros() == u32::from(Self::V4)).and_then(|maske| u8::try_from(maske.leading_ones()).ok())
    }
}

struct Einstellungen {
    werte: Vec<(String, JsonWert)>,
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
    ];
}

impl Foundation for Einstellungen {}

impl Einstellungen {
    const ADRESSE: &'static str = "127.0.0.1";
    const NETZE: &'static [&'static str] = &["127.0.0.0/8"];
    const AUTOR: &'static str = "Werft";
    const MAIL: &'static str = "werft@localhost";
    const STARTPAKET: &'static str = "https://github.com/LEVOGNE/Startpaket.git";

    fn standard() -> Self {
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

    fn laden() -> Self {
        Self::lesen(Ort::fest(Ort::EINSTELLUNGEN))
    }

    fn lesen(datei: &Path) -> Self {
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

    fn mischen(&mut self, paare: Vec<(String, JsonWert)>) {
        for (name, wert) in paare {
            match self.werte.iter_mut().find(|(vorhanden, _)| *vorhanden == name) {
                Some(paar) => paar.1 = wert,
                None => self.werte.push((name, wert)),
            }
        }
    }

    fn wert(&self, schluessel: &str) -> Option<&JsonWert> {
        self.werte.iter().find(|(name, _)| name == schluessel).map(|(_, wert)| wert)
    }

    #[cfg_attr(not(test), expect(dead_code))]
    fn im_netz(&self, adresse: &str) -> bool {
        let Some(adresse) = Netz::adresse(adresse) else { return false };
        matches!(self.wert("netze"), Some(JsonWert::Liste(netze)) if netze.iter().any(|netz| matches!(netz, JsonWert::Text(text) if Netz::cidr(text).is_some_and(|netz| netz.enthaelt(&adresse)))))
    }

    fn json(&self) -> JsonWert {
        JsonWert::Tafel(self.werte.clone())
    }
}

struct TomlLeser {
    zeichen: Vec<char>,
    stelle: usize,
    tiefe: usize,
}

impl TomlLeser {
    const TIEFE: usize = 100;

    fn lesen(text: &str) -> Result<JsonWert, String> {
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

    fn fehler(&self, was: &str) -> String {
        format!("{was} an Zeichen {}", self.stelle)
    }

    fn zeichen(&self) -> Option<char> {
        self.zeichen.get(self.stelle).copied()
    }

    fn danach(&self, weiter: usize) -> Option<char> {
        self.zeichen.get(self.stelle.saturating_add(weiter)).copied()
    }

    fn leer(&mut self) {
        while matches!(self.zeichen(), Some(' ' | '\t')) {
            self.stelle += 1;
        }
    }

    fn kommentar(&mut self) {
        if self.zeichen() == Some('#') {
            while self.zeichen().is_some_and(|zeichen| zeichen != '\n') {
                self.stelle += 1;
            }
        }
    }

    fn leerzeilen(&mut self) {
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

    fn zeilenende(&mut self) -> Result<(), String> {
        self.leer();
        self.kommentar();
        match self.zeichen() {
            None | Some('\n') => Ok(()),
            Some('\r') if self.danach(1) == Some('\n') => Ok(()),
            Some(_) => Err(self.fehler("Zeilenende erwartet")),
        }
    }

    fn erwarten(&mut self, zeichen: char) -> Result<(), String> {
        self.leer();
        if self.zeichen() != Some(zeichen) {
            return Err(self.fehler(&format!("{zeichen} erwartet")));
        }
        self.stelle += 1;
        Ok(())
    }

    fn nackt(zeichen: char) -> bool {
        zeichen.is_ascii_alphanumeric() || zeichen == '_' || zeichen == '-'
    }

    fn schluessel(&mut self) -> Result<Vec<String>, String> {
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

    fn wert(&mut self) -> Result<JsonWert, String> {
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

    fn verschachtelt(&mut self, teil: fn(&mut Self) -> Result<JsonWert, String>) -> Result<JsonWert, String> {
        if self.tiefe >= Self::TIEFE {
            return Err(self.fehler("zu tief verschachtelt"));
        }
        self.tiefe += 1;
        self.stelle += 1;
        let wert = teil(self);
        self.tiefe -= 1;
        wert
    }

    fn liste(&mut self) -> Result<JsonWert, String> {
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

    fn inline(&mut self) -> Result<JsonWert, String> {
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

    fn steuerzeichen(zeichen: char, mehrzeilig: bool) -> bool {
        zeichen.is_control() && zeichen != '\t' && !(mehrzeilig && zeichen == '\n') && !('\u{80}'..='\u{9f}').contains(&zeichen)
    }

    fn einfacher_text(&mut self) -> Result<String, String> {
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

    fn woertlicher_text(&mut self) -> Result<String, String> {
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

    fn mehrzeilig(&mut self, ende: char) -> Result<String, String> {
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

    fn zeilenfortsetzung(&self) -> bool {
        let mut weiter = 1;
        while matches!(self.danach(weiter), Some(' ' | '\t')) {
            weiter += 1;
        }
        matches!(self.danach(weiter), Some('\n')) || (self.danach(weiter) == Some('\r') && self.danach(weiter + 1) == Some('\n'))
    }

    fn maskiert(&mut self) -> Result<char, String> {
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

    fn wort(&mut self) -> Result<JsonWert, String> {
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

    fn deuten(wort: &str) -> Option<JsonWert> {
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

    fn kommazahl(betrag: &str) -> Option<f64> {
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

    fn ohne_striche(text: &str, ziffer: impl Fn(char) -> bool) -> Option<String> {
        let gut = !text.is_empty() && !text.starts_with('_') && !text.ends_with('_') && !text.contains("__") && text.chars().all(|zeichen| zeichen == '_' || ziffer(zeichen));
        gut.then(|| text.replace('_', ""))
    }

    fn zeitpunkt(wort: &str) -> bool {
        let roh = wort.as_bytes();
        let datum = roh.len() >= 10 && roh.get(4) == Some(&b'-') && roh.get(7) == Some(&b'-');
        let zeit = roh.len() >= 8 && roh.get(2) == Some(&b':') && roh.get(5) == Some(&b':');
        (datum || zeit) && wort.chars().all(|zeichen| zeichen.is_ascii_digit() || "-:.+TtZz ".contains(zeichen))
    }

    fn tafel<'a>(wurzel: &'a mut JsonWert, pfad: &[String]) -> Result<&'a mut JsonWert, String> {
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

    fn anhaengen(wurzel: &mut JsonWert, pfad: &[String], tabellenliste: bool) -> Result<(), String> {
        let (letzter, eltern) = pfad.split_last().ok_or("leerer Schlüssel")?;
        let JsonWert::Tafel(paare) = Self::tafel(wurzel, eltern)? else { return Err("keine Tabelle".into()) };
        match paare.iter_mut().find(|(name, _)| name == letzter) {
            Some((_, JsonWert::Liste(liste))) if tabellenliste => liste.push(JsonWert::Tafel(Vec::new())),
            Some(_) => return Err(format!("{letzter} ist keine Liste von Tabellen")),
            None => paare.push((letzter.clone(), JsonWert::Liste(vec![JsonWert::Tafel(Vec::new())]))),
        }
        Ok(())
    }

    fn setzen(wurzel: &mut JsonWert, pfad: &[String], wert: JsonWert) -> Result<(), String> {
        let (letzter, eltern) = pfad.split_last().ok_or("leerer Schlüssel")?;
        let JsonWert::Tafel(paare) = Self::tafel(wurzel, eltern)? else { return Err("keine Tabelle".into()) };
        if paare.iter().any(|(name, _)| name == letzter) {
            return Err(format!("Schlüssel {letzter} doppelt"));
        }
        paare.push((letzter.clone(), wert));
        Ok(())
    }
}

struct Ausgabe {
    code: i32,
    aus: String,
    fehler: String,
}

#[derive(Debug)]
enum Fehlschlag {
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

trait Prozess: Foundation {
    fn starten(&self, befehl: &Befehl) -> Result<Ausgabe, Fehlschlag>;

    fn stroemen(&self, befehl: &Befehl, zeile: &mut dyn FnMut(&str)) -> Result<Ausgabe, Fehlschlag> {
        let ausgabe = self.starten(befehl)?;
        ausgabe.aus.lines().for_each(&mut *zeile);
        Ok(ausgabe)
    }
}

struct Befehl {
    argumente: Vec<OsString>,
    ordner: Option<PathBuf>,
    umgebung: Option<Vec<(OsString, OsString)>>,
    eingabe: Option<String>,
    zeit: Duration,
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
    const ZEIT: Duration = Duration::from_secs(600);
    const KOPF: usize = 3;
    const MELDUNG: usize = 1500;

    fn neu<T: Into<OsString>>(argumente: impl IntoIterator<Item = T>) -> Self {
        Self { argumente: argumente.into_iter().map(Into::into).collect(), ordner: None, umgebung: None, eingabe: None, zeit: Self::ZEIT }
    }

    fn im(mut self, ordner: impl Into<PathBuf>) -> Self {
        self.ordner = Some(ordner.into());
        self
    }

    fn mit_umgebung(mut self, umgebung: Vec<(OsString, OsString)>) -> Self {
        self.umgebung = Some(umgebung);
        self
    }

    fn mit_eingabe(mut self, eingabe: Option<&str>) -> Self {
        self.eingabe = eingabe.map(str::to_string);
        self
    }

    fn mit_zeit(mut self, zeit: Duration) -> Self {
        self.zeit = zeit;
        self
    }

    fn kopf(&self) -> String {
        self.argumente.iter().take(Self::KOPF).map(|teil| teil.to_string_lossy()).collect::<Vec<_>>().join(" ")
    }

    fn wo(&self) -> String {
        self.ordner.as_ref().map_or_else(|| ".".to_string(), |ordner| ordner.to_string_lossy().into_owned())
    }

    fn ende(text: &str) -> String {
        let text = text.trim();
        let zahl = text.chars().count();
        text.chars().skip(zahl.saturating_sub(Self::MELDUNG)).collect()
    }

    fn ersetzen(&self) -> Fehlschlag {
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

    fn ausfuehren(&self, prozess: &impl Prozess) -> Result<String, Fehlschlag> {
        let ausgabe = self.roh(prozess)?;
        if ausgabe.code != 0 {
            let meldung = if ausgabe.fehler.is_empty() { &ausgabe.aus } else { &ausgabe.fehler };
            return Err(Fehlschlag::Code { kopf: self.kopf(), meldung: Self::ende(meldung) });
        }
        Ok(ausgabe.aus.trim().to_string())
    }

    fn roh(&self, prozess: &impl Prozess) -> Result<Ausgabe, Fehlschlag> {
        self.gefuehrt(|| prozess.starten(self))
    }

    fn strom(&self, prozess: &impl Prozess, zeile: &mut dyn FnMut(&str)) -> Result<Ausgabe, Fehlschlag> {
        self.gefuehrt(|| prozess.stroemen(self, zeile))
    }

    fn gefuehrt(&self, lauf: impl FnOnce() -> Result<Ausgabe, Fehlschlag>) -> Result<Ausgabe, Fehlschlag> {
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
struct Prozesse;

impl Prozesse {
    const TAKT: Duration = Duration::from_millis(50);

    fn lesen(mut rohr: impl io::Read + Send + 'static) -> std::thread::JoinHandle<String> {
        std::thread::spawn(move || {
            let mut roh = Vec::new();
            let _ = rohr.read_to_end(&mut roh);
            String::from_utf8_lossy(&roh).into_owned()
        })
    }

    fn code(status: std::process::ExitStatus) -> i32 {
        use std::os::unix::process::ExitStatusExt as _;
        status.code().or_else(|| status.signal().map(|signal| -signal)).unwrap_or(-1)
    }

    fn abbrechen(kind: &mut std::process::Child) {
        let _ = kind.kill();
        let _ = kind.wait();
    }

    const GNADENFRIST: Duration = Duration::from_secs(2);
    const ABWARTEN: Duration = Duration::from_secs(10);
    const NACHLESEN: Duration = Duration::from_secs(15);

    fn vorbereiten(befehl: &Befehl) -> Result<std::process::Command, Fehlschlag> {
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

    fn gruppe_beenden(kind: &mut std::process::Child) {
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

    fn zeilen(rohr: impl io::Read + Send + 'static, sender: std::sync::mpsc::Sender<String>) -> std::thread::JoinHandle<()> {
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

struct Git<P: Prozess = Prozesse> {
    ordner: PathBuf,
    umgebung: Vec<(OsString, OsString)>,
    quelle: String,
    prozess: P,
}

impl<P: Prozess> Part for Git<P> {
    type Level = Tier<1>;
    const NAME: &'static str = "Git";
}

impl<P: Prozess> Foundation for Git<P> {}

#[cfg_attr(not(test), expect(dead_code))]
impl Git {
    fn neu(ordner: impl Into<PathBuf>, schluessel: Option<&str>) -> Self {
        Self::mit(ordner, schluessel, Self::QUELLE, Prozesse)
    }
}

impl<P: Prozess> Git<P> {
    const QUELLE: &'static str = "https://github.com/";
    const KOPFZEILE: &'static str = "http.https://github.com/.extraheader";

    fn mit(ordner: impl Into<PathBuf>, schluessel: Option<&str>, quelle: &str, prozess: P) -> Self {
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

    fn setzen(umgebung: &mut Vec<(OsString, OsString)>, name: &str, wert: &str) {
        match umgebung.iter_mut().find(|(bekannt, _)| bekannt == name) {
            Some((_, alt)) => *alt = wert.into(),
            None => umgebung.push((name.into(), wert.into())),
        }
    }

    fn befehl(&self, argumente: Vec<OsString>) -> Befehl {
        Befehl::neu(argumente).mit_umgebung(self.umgebung.clone())
    }

    fn aufruf(&self, argumente: &[&str], eingabe: Option<&str>) -> Result<String, Fehlschlag> {
        let mut alle: Vec<OsString> = vec!["git".into(), "-C".into(), self.ordner.clone().into()];
        alle.extend(argumente.iter().map(OsString::from));
        self.befehl(alle).mit_eingabe(eingabe).ausfuehren(&self.prozess)
    }

    fn holen(&self, repo: &str, zweig: &str) -> Result<(), Fehlschlag> {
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

struct Sprache {
    kennung: &'static str,
    titel: &'static str,
    marker: &'static [&'static str],
    hinweis: &'static str,
}

#[cfg_attr(not(test), expect(dead_code))]
impl Sprache {
    const TAFEL: &'static [Sprache] = &[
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

    fn gehoert(&self, ordner: &Path) -> bool {
        self.marker.iter().any(|datei| ordner.join(datei).is_file())
    }

    fn alle(ordner: &Path) -> Vec<&'static Sprache> {
        Self::TAFEL.iter().filter(|sprache| sprache.gehoert(ordner)).collect()
    }

    fn erkennen(ordner: &Path) -> Option<&'static Sprache> {
        Self::alle(ordner).into_iter().next()
    }

    fn sicht(ordner: &Path) -> Option<JsonWert> {
        Self::erkennen(ordner).map(|sprache| JsonWert::Tafel(vec![("kennung".into(), JsonWert::Text(sprache.kennung.into())), ("titel".into(), JsonWert::Text(sprache.titel.into()))]))
    }

    fn vorspann(ordner: &Path) -> String {
        Self::erkennen(ordner).map_or_else(String::new, |sprache| format!("{}\n\n", sprache.hinweis))
    }
}

#[derive(Clone, Debug)]
struct Gesuch {
    methode: String,
    adresse: String,
    kopf: Vec<(String, String)>,
    inhalt: Option<Vec<u8>>,
    zeit: Duration,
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
    const LOKAL: &'static str = "http://127.0.0.1:";
    const PORTSTELLEN: usize = 5;

    fn lokal(adresse: &str) -> bool {
        let Some(rest) = adresse.strip_prefix(Self::LOKAL) else { return false };
        let port = rest.split_once('/').map_or(rest, |(port, _)| port);
        (1..=Self::PORTSTELLEN).contains(&port.len()) && port.bytes().all(|zeichen| zeichen.is_ascii_digit()) && port.parse::<u16>().is_ok_and(|port| port > 0)
    }

    fn neu(methode: &str, adresse: impl Into<String>, zeit: Duration) -> Self {
        Self { methode: methode.to_string(), adresse: adresse.into(), kopf: Vec::new(), inhalt: None, zeit }
    }

    fn mit_kopf(mut self, name: &str, wert: &str) -> Self {
        self.kopf.push((name.to_string(), wert.to_string()));
        self
    }

    fn mit_inhalt(mut self, inhalt: Vec<u8>) -> Self {
        self.inhalt = Some(inhalt);
        self
    }

    fn kopfwert(&self, name: &str) -> Option<&str> {
        self.kopf.iter().find(|(bekannt, _)| bekannt.eq_ignore_ascii_case(name)).map(|(_, wert)| wert.as_str())
    }

    fn wo(&self) -> String {
        format!("{} {}", self.methode, self.adresse)
    }

    fn schicken(&self, anfrage: &impl Anfrage) -> Result<Antwort, Netzfehler> {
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
struct Antwort {
    code: u16,
    inhalt: Vec<u8>,
}

impl Antwort {
    fn erfolg(&self) -> bool {
        (200..300).contains(&self.code)
    }
}

#[derive(Clone, Debug)]
enum Netzfehler {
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

trait Anfrage: Foundation {
    fn senden(&self, gesuch: &Gesuch) -> Result<Antwort, Netzfehler>;
}

#[derive(Clone)]
struct Https;

impl Https {
    const GRENZE: u64 = 16 * 1024 * 1024;
}

impl Anfrage for Https {
    fn senden(&self, gesuch: &Gesuch) -> Result<Antwort, Netzfehler> {
        Self::schicken(gesuch, true)
    }
}

impl Https {
    fn schicken(gesuch: &Gesuch, pruefen: bool) -> Result<Antwort, Netzfehler> {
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

struct GitHub<A: Anfrage = Https> {
    repo: String,
    schluessel: Option<String>,
    anfrage: A,
}

impl<A: Anfrage> Part for GitHub<A> {
    type Level = Tier<1>;
    const NAME: &'static str = "GitHub";
}

impl<A: Anfrage> Foundation for GitHub<A> {}

#[cfg_attr(not(test), expect(dead_code))]
impl GitHub {
    fn neu(repo: &str, schluessel: Option<&str>) -> Self {
        Self::mit(repo, schluessel, Https)
    }
}

impl<A: Anfrage> GitHub<A> {
    const API: &'static str = "https://api.github.com";
    const ZEIT: Duration = Duration::from_secs(30);
    const AUSZUG: usize = 300;

    fn mit(repo: &str, schluessel: Option<&str>, anfrage: A) -> Self {
        let schluessel = schluessel.filter(|schluessel| !schluessel.is_empty()).map(str::to_string);
        if let Some(schluessel) = &schluessel {
            Log::verbergen(schluessel);
        }
        Self { repo: repo.to_string(), schluessel, anfrage }
    }

    fn aufrufen(&self, methode: &str, pfad: &str, daten: Option<&JsonWert>, anmelden: bool) -> Result<JsonWert, Netzfehler> {
        self.konto(methode, &format!("/repos/{}{pfad}", self.repo), daten, anmelden)
    }

    fn konto(&self, methode: &str, pfad: &str, daten: Option<&JsonWert>, anmelden: bool) -> Result<JsonWert, Netzfehler> {
        self.gesuch(methode, pfad, daten, anmelden).schicken(&self.anfrage).and_then(|antwort| Self::antwort(methode, pfad, &antwort))
    }

    fn gesuch(&self, methode: &str, pfad: &str, daten: Option<&JsonWert>, anmelden: bool) -> Gesuch {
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

    fn antwort(methode: &str, pfad: &str, antwort: &Antwort) -> Result<JsonWert, Netzfehler> {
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

struct Benutzerdatenbank {
    passwd: PathBuf,
    group: PathBuf,
}

impl Benutzerdatenbank {
    const PASSWD: &'static str = "etc/passwd";
    const GROUP: &'static str = "etc/group";

    fn unter(wurzel: &Path) -> Self {
        Self { passwd: wurzel.join(Self::PASSWD), group: wurzel.join(Self::GROUP) }
    }

    fn besitzer(&self, benutzer: &str) -> io::Result<(u32, u32)> {
        let fehlt = |was: &str| io::Error::new(io::ErrorKind::NotFound, format!("{was} fehlt in der Benutzerdatenbank: {benutzer}"));
        let kennung = Self::suchen(&fs::read(&self.passwd)?, benutzer).ok_or_else(|| fehlt("Benutzer"))?;
        let gruppe = Self::suchen(&fs::read(&self.group)?, benutzer).ok_or_else(|| fehlt("Gruppe"))?;
        Ok((kennung, gruppe))
    }

    fn suchen(roh: &[u8], name: &str) -> Option<u32> {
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

trait Besitzer: Foundation {
    fn uebergeben(&self, pfad: &Path, benutzer: u32, gruppe: u32) -> io::Result<()>;
}

struct Chown;

impl Besitzer for Chown {
    fn uebergeben(&self, pfad: &Path, benutzer: u32, gruppe: u32) -> io::Result<()> {
        std::os::unix::fs::chown(pfad, Some(benutzer), Some(gruppe))
    }
}

struct Fassung;

impl Fassung {
    const VERSION: &'static str = "version = \"";

    fn datei(pfad: &Path) -> io::Result<String> {
        fs::read_to_string(pfad).map(|text| Self::zeilenenden(&text))
    }

    fn zeilenenden(text: &str) -> String {
        text.replace("\r\n", "\n").replace('\r', "\n")
    }

    fn zeilenanfaenge(text: &str) -> impl Iterator<Item = usize> + '_ {
        std::iter::once(0).chain(text.match_indices('\n').map(|(stelle, _)| stelle + 1))
    }

    fn lesen(text: &str) -> Option<String> {
        Self::zeilenanfaenge(text).find_map(|anfang| {
            let rest = text[anfang..].strip_prefix(Self::VERSION)?;
            rest.find('"').filter(|ende| *ende > 0).map(|ende| rest[..ende].to_string())
        })
    }

    fn ganzzahl(text: &str) -> Option<i128> {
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

    fn naechste(version: &str) -> Result<String, String> {
        let (vorn, letzte) = version.rsplit_once('.').map_or((None, version), |(vorn, letzte)| (Some(vorn), letzte));
        let zahl = Self::ganzzahl(letzte).ok_or_else(|| format!("invalid literal for int() with base 10: '{letzte}'"))?;
        let neu = zahl.checked_add(1).ok_or_else(|| format!("Version {version} ist zu groß"))?;
        Ok(vorn.map_or_else(|| neu.to_string(), |vorn| format!("{vorn}.{neu}")))
    }

    fn eigene(text: &str, alt: &str, neu: &str) -> String {
        let suche = format!("{}{alt}\"", Self::VERSION);
        match Self::zeilenanfaenge(text).find(|anfang| text[*anfang..].starts_with(&suche)) {
            Some(anfang) => format!("{}{}{neu}\"{}", &text[..anfang], Self::VERSION, &text[anfang + suche.len()..]),
            None => text.to_string(),
        }
    }

    fn abhaengigkeit(text: &str, paket: &str, alt: &str, neu: &str) -> String {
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

    fn manifest(text: &str, pakete: &[String], alt: &str, neu: &str) -> String {
        pakete.iter().fold(Self::eigene(text, alt, neu), |text, paket| Self::abhaengigkeit(&text, paket, alt, neu))
    }

    fn sperrdatei(text: &str, pakete: &[String], alt: &str, neu: &str) -> String {
        pakete.iter().fold(text.to_string(), |text, paket| text.replace(&format!("name = \"{paket}\"\nversion = \"{alt}\""), &format!("name = \"{paket}\"\nversion = \"{neu}\"")))
    }
}

struct Aenderung;

impl Aenderung {
    const VERBOTEN: &'static [&'static str] = &["diff --git a/.github/", "+++ b/.github/", "--- a/.github/"];

    fn verboten(patch: &str) -> bool {
        Fassung::zeilenanfaenge(patch).any(|anfang| Self::VERBOTEN.iter().any(|kopf| patch[anfang..].starts_with(kopf)))
    }
}

#[derive(Debug, PartialEq)]
enum Eintrag {
    Datei(PathBuf, Vec<u8>),
    Ordner(PathBuf),
}

struct Archiv;

impl Archiv {
    const BLOCK: usize = 512;
    const NAME: std::ops::Range<usize> = 0..100;
    const GROESSE: std::ops::Range<usize> = 124..136;
    const SUMME: std::ops::Range<usize> = 148..156;
    const ART: usize = 156;
    const MARKE: std::ops::Range<usize> = 257..262;
    const VORSILBE: std::ops::Range<usize> = 345..500;

    fn eintraege(roh: &[u8]) -> Result<Vec<Eintrag>, String> {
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

    fn text(feld: &[u8]) -> Result<&str, String> {
        let ende = feld.iter().position(|byte| *byte == 0).unwrap_or(feld.len());
        std::str::from_utf8(&feld[..ende]).map_err(|_| "Ein Name im Archiv ist kein UTF-8".to_string())
    }

    fn name(kopf: &[u8]) -> Result<String, String> {
        let name = Self::text(&kopf[Self::NAME])?;
        let vorsilbe = if &kopf[Self::MARKE] == b"ustar" { Self::text(&kopf[Self::VORSILBE])? } else { "" };
        Ok(if vorsilbe.is_empty() { name.to_string() } else { format!("{vorsilbe}/{name}") })
    }

    fn oktal(feld: &[u8]) -> Option<usize> {
        let text = std::str::from_utf8(feld).ok()?.trim_matches(|zeichen: char| zeichen == '\0' || zeichen == ' ');
        if text.is_empty() {
            return Some(0);
        }
        if !text.bytes().all(|byte| (b'0'..=b'7').contains(&byte)) {
            return None;
        }
        usize::from_str_radix(text, 8).ok()
    }

    fn pruefsumme(kopf: &[u8]) -> Result<(), String> {
        let erwartet = Self::oktal(&kopf[Self::SUMME]).ok_or("Die Prüfsumme im Kopf ist unlesbar")?;
        let summe: usize = kopf.iter().enumerate().map(|(stelle, byte)| if Self::SUMME.contains(&stelle) { usize::from(b' ') } else { usize::from(*byte) }).sum();
        if summe == erwartet { Ok(()) } else { Err("Die Prüfsumme eines Kopfs stimmt nicht".into()) }
    }

    fn pax(inhalt: &[u8]) -> Result<Option<String>, String> {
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

    fn pfad(name: &str) -> Result<PathBuf, String> {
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

    fn auspacken(roh: &[u8], ziel: &Path) -> Result<usize, String> {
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

#[derive(Clone)]
struct Lokal;

impl Anfrage for Lokal {
    fn senden(&self, gesuch: &Gesuch) -> Result<Antwort, Netzfehler> {
        if !gesuch.adresse.starts_with(Lokal::ADRESSE) {
            return Err(Netzfehler::Verbindung { wo: gesuch.wo(), grund: "Ohne Zertifikatsprüfung nur zu diesem Rechner".into() });
        }
        Https::schicken(gesuch, false)
    }
}

impl Lokal {
    const ADRESSE: &'static str = "https://127.0.0.1:";
}

struct Modelltafel {
    aufgabe: String,
}

impl Part for Modelltafel {
    type Level = Tier<1>;
    const NAME: &'static str = "Modelltafel";
    const RULES: &'static [Rule<Self>] = &[Rule { text: "Jede Aufgabe hat ein festes Modell", holds: |tafel| Modelltafel::AUFGABEN.iter().any(|(aufgabe, _)| *aufgabe == tafel.aufgabe) }];
}

impl Foundation for Modelltafel {}

#[cfg_attr(not(test), expect(dead_code))]
impl Modelltafel {
    const AUFGABEN: &'static [(&'static str, &'static str)] = &[
        ("sichten", "haiku"),
        ("regelhelfer", "haiku"),
        ("chronik", "haiku"),
        ("meldung", "haiku"),
        ("gespraech", "sonnet"),
        ("einschaetzung", "sonnet"),
        ("moment", "sonnet"),
        ("roadmap", "sonnet"),
        ("regeln", "sonnet"),
        ("reparatur", "sonnet"),
        ("reparatur_schwer", "opus"),
        ("planen", "opus"),
        ("bauen", "opus"),
        ("nacharbeit", "opus"),
    ];
    const MODELLE: &'static [&'static str] = &["haiku", "sonnet", "opus"];

    fn fuer(aufgabe: &str) -> Result<&'static str, String> {
        let gebrochen = Self { aufgabe: aufgabe.to_owned() }.broken();
        let modell = Self::AUFGABEN.iter().find(|(name, _)| *name == aufgabe).map(|(_, modell)| *modell).filter(|_| gebrochen.is_empty());
        modell.ok_or_else(|| format!("{}: {aufgabe}", gebrochen.join("; ")))
    }
}

struct KiFrage {
    modell: &'static str,
    runden: String,
    auftrag: String,
    ordner: PathBuf,
    werkzeuge: String,
    verboten: String,
    verlauf: Option<PathBuf>,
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

#[cfg_attr(not(test), expect(dead_code))]
impl KiFrage {
    fn neu(aufgabe: &str, runden: &str, auftrag: impl Into<String>, ordner: impl Into<PathBuf>) -> Result<Self, String> {
        Ok(Self { modell: Modelltafel::fuer(aufgabe)?, runden: runden.to_owned(), auftrag: auftrag.into(), ordner: ordner.into(), werkzeuge: String::new(), verboten: String::new(), verlauf: None })
    }

    fn mit_werkzeugen(mut self, werkzeuge: &str, verboten: &str) -> Self {
        werkzeuge.clone_into(&mut self.werkzeuge);
        verboten.clone_into(&mut self.verboten);
        self
    }

    fn mit_verlauf(mut self, verlauf: impl Into<PathBuf>) -> Self {
        self.verlauf = Some(verlauf.into());
        self
    }
}

struct Strom {
    modell: &'static str,
    verlauf: Option<PathBuf>,
    roh: Option<PathBuf>,
    ergebnis: Option<JsonWert>,
}

impl Part for Strom {
    type Level = Tier<1>;
    const NAME: &'static str = "Strom";
}

impl Foundation for Strom {}

#[cfg_attr(not(test), expect(dead_code))]
impl Strom {
    const ROH: &'static str = "strom.jsonl";
    const DENKT: usize = 700;
    const SCHRITT: usize = 300;
    const KI_ORDNER: &'static str = "/srv/pruef/ki/";
    const WOERTER: &'static [(&'static str, &'static str)] =
        &[("Read", "liest"), ("Edit", "ändert"), ("MultiEdit", "ändert"), ("Write", "schreibt"), ("Bash", "führt aus"), ("Grep", "sucht"), ("Glob", "sucht Dateien"), ("TodoWrite", "plant")];
    const ZIELE: &'static [&'static str] = &["file_path", "command", "pattern", "path"];
    const LIMIT: &'static [&'static str] = &["usage limit", "spend limit", "spending limit", "credit balance", "regain access"];
    const KNAPP: &'static str = "insufficient";
    const GUTHABEN: &'static str = "credit";
    const ABSTAND: usize = 20;

    fn neu(modell: &'static str, verlauf: Option<&Path>) -> Self {
        let roh = verlauf.map(|verlauf| verlauf.with_file_name(Self::ROH)).filter(|roh| match fs::OpenOptions::new().create(true).append(true).open(roh) {
            Ok(_) => true,
            Err(grund) => {
                Self::log("rohprotokoll", &[("wo", &roh.to_string_lossy()), ("ergebnis", &format!("Rohprotokoll nicht anlegbar: {grund}"))]);
                false
            }
        });
        Self { modell, verlauf: verlauf.map(Path::to_path_buf), roh, ergebnis: None }
    }

    fn tafel(paare: Vec<(&str, JsonWert)>) -> JsonWert {
        JsonWert::Tafel(paare.into_iter().map(|(name, wert)| (name.to_owned(), wert)).collect())
    }

    fn zeile(&mut self, zeile: &str) {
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

    fn bloecke(&self, ereignis: &JsonWert) {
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

    fn wort(wert: Option<&JsonWert>) -> String {
        match wert {
            None => String::new(),
            Some(JsonWert::Nichts) => "None".into(),
            Some(JsonWert::Wahrheit(wahr)) => (if *wahr { "True" } else { "False" }).into(),
            Some(JsonWert::Text(text)) => text.clone(),
            Some(anders) => JsonSchreiber::ZEILE.text(anders),
        }
    }

    fn anfang(text: &str, zeichen: usize) -> String {
        text.chars().take(zeichen).collect()
    }

    fn schritt(name: &str, eingabe: Option<&JsonWert>) -> String {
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

    fn ohne_ki_ordner(text: &str) -> String {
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

    fn notieren(&self, art: &str, text: &str) {
        if let Some(verlauf) = &self.verlauf {
            Self::eintragen(verlauf, self.modell, art, text);
        }
    }

    fn eintragen(verlauf: &Path, modell: &str, art: &str, text: &str) {
        let eintrag = Self::tafel(vec![
            ("zeit", JsonWert::Komma(Uhr::jetzt())),
            ("modell", JsonWert::Text(modell.to_owned())),
            ("art", JsonWert::Text(art.to_owned())),
            ("text", JsonWert::Text(text.to_owned())),
        ]);
        let _ = JsonSchreiber::anhaengen(verlauf, &eintrag);
    }

    fn feld(&self, name: &str) -> Option<&JsonWert> {
        self.ergebnis.as_ref().and_then(|ereignis| ereignis.feld(name))
    }

    fn text(&self) -> String {
        match self.feld("result") {
            Some(JsonWert::Text(text)) => text.clone(),
            Some(zahl @ (JsonWert::Ganz(_) | JsonWert::Komma(_))) if KiAntwort::wahr(Some(zahl)) => JsonSchreiber::ZEILE.text(zahl),
            _ => String::new(),
        }
    }

    fn kosten(&self) -> f64 {
        let kosten = match self.feld("total_cost_usd") {
            Some(JsonWert::Komma(zahl)) => *zahl,
            Some(JsonWert::Ganz(ziffern) | JsonWert::Text(ziffern)) => ziffern.trim().parse().unwrap_or(0.0),
            _ => 0.0,
        };
        if kosten.is_finite() { kosten } else { 0.0 }
    }

    fn limit(text: &str) -> bool {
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

    fn antwort(&self, code: Option<i32>, frage: &KiFrage) -> KiAntwort {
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
#[cfg_attr(not(test), expect(dead_code))]
struct KiAntwort {
    text: String,
    kosten: f64,
    gescheitert: bool,
    limit: Option<String>,
}

#[cfg_attr(not(test), expect(dead_code))]
impl KiAntwort {
    const RUNDENLIMIT: &'static str = "error_max_turns";
    const ZEIT: Duration = Duration::from_secs(45 * 60);

    fn gescheitert(text: String) -> Self {
        Self { text, kosten: 0.0, gescheitert: true, limit: None }
    }

    fn strom(aus: &str, code: i32, frage: &KiFrage) -> Self {
        let mut strom = Strom::neu(frage.modell, None);
        aus.lines().for_each(|zeile| strom.zeile(zeile));
        strom.antwort(Some(code), frage)
    }

    fn wahr(wert: Option<&JsonWert>) -> bool {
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

#[cfg_attr(not(test), expect(dead_code))]
trait Ki: Foundation {
    fn fragen(&self, frage: &KiFrage, schluessel: &str) -> KiAntwort;
}

#[cfg_attr(not(test), expect(dead_code))]
struct Claude<P: Prozess = Prozesse> {
    programm: PathBuf,
    prozess: P,
}

impl<P: Prozess> Part for Claude<P> {
    type Level = Tier<1>;
    const NAME: &'static str = "Claude";
}

impl<P: Prozess> Foundation for Claude<P> {}

#[cfg_attr(not(test), expect(dead_code))]
impl Claude {
    fn neu() -> Self {
        Self::mit(PathBuf::from(Ort::CLAUDE), Prozesse)
    }
}

#[cfg_attr(not(test), expect(dead_code))]
impl<P: Prozess> Claude<P> {
    const ZEIT: Duration = KiAntwort::ZEIT;
    const SCHLUESSEL: &'static str = "ANTHROPIC_API_KEY";
    const STILL: &'static [(&'static str, &'static str)] = &[("DISABLE_AUTOUPDATER", "1"), ("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC", "1")];

    fn mit(programm: PathBuf, prozess: P) -> Self {
        Self { programm, prozess }
    }

    fn befehl(&self, frage: &KiFrage, schluessel: &str, umgebung: impl IntoIterator<Item = (OsString, OsString)>) -> Befehl {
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

    fn gross(modell: &str) -> String {
        let mut zeichen = modell.chars();
        zeichen.next().map(|erstes| erstes.to_uppercase().chain(zeichen.flat_map(char::to_lowercase)).collect()).unwrap_or_default()
    }

    fn mitlesen(&self, frage: &KiFrage, schluessel: &str) -> KiAntwort {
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

struct Vorlage;

#[cfg_attr(not(test), expect(dead_code))]
impl Vorlage {
    fn fuellen(muster: &str, werte: &[(&str, &str)]) -> String {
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

    fn anfang(text: &str, zeichen: usize) -> String {
        text.chars().take(zeichen).collect()
    }

    fn ende(text: &str, zeichen: usize) -> String {
        let zahl = text.chars().count();
        text.chars().skip(zahl.saturating_sub(zeichen)).collect()
    }
}

struct Kiorte {
    pruef: PathBuf,
    berichte: PathBuf,
    kopien: PathBuf,
    moment: PathBuf,
    roadmap: PathBuf,
    anweisungen: PathBuf,
    strecke: PathBuf,
    heim: PathBuf,
}

#[cfg_attr(not(test), expect(dead_code))]
impl Kiorte {
    fn neu(heim: &Path) -> Self {
        Self {
            pruef: PathBuf::from(Ort::PRUEF),
            berichte: PathBuf::from(Ort::BERICHTE),
            kopien: PathBuf::from(Ort::KI),
            moment: PathBuf::from(Ort::MOMENT),
            roadmap: PathBuf::from(Ort::ROADMAP),
            anweisungen: PathBuf::from(Ort::ANWEISUNGEN),
            strecke: PathBuf::from(Ort::STRECKE),
            heim: heim.to_path_buf(),
        }
    }

    fn unter(wurzel: &Path) -> Self {
        Self {
            pruef: wurzel.to_path_buf(),
            berichte: wurzel.join("berichte"),
            kopien: wurzel.join("ki"),
            moment: wurzel.join("strecke/moment"),
            roadmap: wurzel.join("strecke/roadmap"),
            anweisungen: wurzel.join("anweisungen.json"),
            strecke: wurzel.join("strecke"),
            heim: wurzel.to_path_buf(),
        }
    }
}

parts!(Foundation = 1: Ausgabe, Fehlschlag, Prozesse, Sprache, Antwort, Netzfehler, Https, Benutzerdatenbank, Chown, Fassung, Aenderung, Eintrag, Archiv, Lokal, KiAntwort, Vorlage, Kiorte);

#[cfg(test)]
struct Dice {
    zustand: u64,
}

#[cfg(test)]
impl Dice {
    const GOLD: u64 = 0x9E37_79B9_7F4A_7C15;

    fn new(basis: u64) -> Self {
        Self { zustand: Self::seed(basis) }
    }

    fn seed(basis: u64) -> u64 {
        Self::seed_aus(basis, env::var_os("WERFT_FUZZ_SEED"))
    }

    fn rounds(basis: u64) -> u64 {
        Self::rounds_aus(basis, env::var_os("WERFT_FUZZ_ROUNDS"))
    }

    fn seed_aus(basis: u64, wert: Option<OsString>) -> u64 {
        match Self::lesen("WERFT_FUZZ_SEED", wert) {
            None => basis,
            Some(startwert) => basis ^ Self { zustand: startwert }.zahl(),
        }
    }

    fn rounds_aus(basis: u64, wert: Option<OsString>) -> u64 {
        match Self::lesen("WERFT_FUZZ_ROUNDS", wert) {
            None => basis,
            Some(0) => panic!("WERFT_FUZZ_ROUNDS muss mindestens 1 sein"),
            Some(faktor) => basis.saturating_mul(faktor),
        }
    }

    fn lesen(name: &str, wert: Option<OsString>) -> Option<u64> {
        let roh = wert?;
        Some(roh.to_str().and_then(|text| text.trim().parse().ok()).unwrap_or_else(|| panic!("{name} ist keine Zahl: {}", roh.to_string_lossy())))
    }

    fn zahl(&mut self) -> u64 {
        self.zustand = self.zustand.wrapping_add(Self::GOLD);
        let mut wert = self.zustand;
        wert = (wert ^ (wert >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        wert = (wert ^ (wert >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        wert ^ (wert >> 31)
    }

    fn bis(&mut self, grenze: u64) -> u64 {
        if grenze == 0 { 0 } else { self.zahl() % grenze }
    }
}

#[cfg(test)]
parts!(Foundation = 1: Dice);

parts!(Foundation = 1: Settings, Problem, SecurityLog, Secret, Cookies, Client, Throttle, Passwords, Input, Number, Ort, Uhr, JsonWert, JsonLeser, JsonSchreiber, Netz, TomlLeser);

#[derive(Clone)]
struct Database {
    path: PathBuf,
}

impl Database {
    const MIGRATIONS: &'static [&'static str] = &[concat!(
        "CREATE TABLE tenant (id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE, created TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);",
        " CREATE TABLE account (id INTEGER PRIMARY KEY, tenant_id INTEGER NOT NULL REFERENCES tenant(id), email TEXT NOT NULL UNIQUE COLLATE NOCASE,",
        " name TEXT NOT NULL, role TEXT NOT NULL CHECK (role IN ('admin', 'user')), password TEXT NOT NULL, active INTEGER NOT NULL DEFAULT 1,",
        " created TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);",
        " CREATE INDEX account_tenant ON account (tenant_id);",
        " CREATE TABLE session (id TEXT PRIMARY KEY, account_id INTEGER NOT NULL REFERENCES account(id) ON DELETE CASCADE, expires INTEGER NOT NULL);",
        " CREATE INDEX session_account ON session (account_id)"
    )];

    fn connect(&self) -> rusqlite::Result<Connection> {
        let connection = Connection::open(&self.path)?;
        connection.busy_timeout(Duration::from_secs(5))?;
        connection.execute_batch("PRAGMA foreign_keys = ON; PRAGMA synchronous = NORMAL;")?;
        Ok(connection)
    }

    fn migrate(&self) -> Result<(), String> {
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

    fn transaction(connection: &Connection) -> rusqlite::Result<Transaction<'_>> {
        Transaction::new_unchecked(connection, TransactionBehavior::Immediate)
    }

    async fn run<T, F>(&self, work: F) -> Result<T, Problem>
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

    async fn healthy(&self) -> bool {
        self.run(|connection| connection.query_row("SELECT 1", [], |_| Ok(()))).await.is_ok()
    }
}

#[cfg_attr(not(test), expect(dead_code))]
struct Zustand {
    datei: PathBuf,
    daten: Vec<(String, JsonWert)>,
}

#[cfg_attr(not(test), expect(dead_code))]
impl Zustand {
    fn laden() -> Self {
        Self::oeffnen(Ort::fest(Ort::ZUSTAND))
    }

    fn oeffnen(datei: &Path) -> Self {
        Self { datei: datei.to_path_buf(), daten: JsonLeser::datei_tafel::<Self>(datei).unwrap_or_default() }
    }

    fn projekt(&self, kennung: &str) -> Vec<(String, JsonWert)> {
        match self.daten.iter().find(|(name, _)| name == kennung) {
            Some((_, JsonWert::Tafel(paare))) => paare.clone(),
            _ => Vec::new(),
        }
    }

    fn setzen(&mut self, kennung: &str, eintrag: JsonWert) -> io::Result<()> {
        match self.daten.iter_mut().find(|(name, _)| name == kennung) {
            Some(paar) => paar.1 = eintrag,
            None => self.daten.push((kennung.to_owned(), eintrag)),
        }
        self.sichern()
    }

    fn streichen(&mut self, kennung: &str) -> io::Result<()> {
        let Some(stelle) = self.daten.iter().position(|(name, _)| name == kennung) else {
            return Ok(());
        };
        self.daten.remove(stelle);
        self.sichern()
    }

    fn sichern(&mut self) -> io::Result<()> {
        let wert = JsonWert::Tafel(std::mem::take(&mut self.daten));
        let ergebnis = JsonSchreiber::DATEI.ablegen(&self.datei, &wert);
        if let JsonWert::Tafel(paare) = wert {
            self.daten = paare;
        }
        ergebnis
    }
}

#[cfg_attr(not(test), expect(dead_code))]
struct Tagebuch {
    ziel: Option<PathBuf>,
    quellen: Vec<PathBuf>,
}

#[cfg_attr(not(test), expect(dead_code))]
impl Tagebuch {
    const LESEN: usize = 400;
    const KUERZE: usize = 4_000;

    fn fuer(ort: &Ort) -> Self {
        Self { ziel: ort.tagebuch().map(Path::to_path_buf), quellen: Ort::TAGEBUECHER.iter().map(|(_, datei)| PathBuf::from(datei)).collect() }
    }

    fn schreiben(&self, art: &str, text: &str, projekt: &str) -> io::Result<()> {
        self.eintragen(Uhr::jetzt(), art, text, projekt)
    }

    fn eintragen(&self, zeit: f64, art: &str, text: &str, projekt: &str) -> io::Result<()> {
        let Some(ziel) = &self.ziel else {
            Self::log("ohne_tagebuch", &[("art", art), ("text", text)]);
            return Ok(());
        };
        JsonSchreiber::anhaengen(ziel, &Self::zeile(zeit, art, text, projekt))
    }

    fn zeile(zeit: f64, art: &str, text: &str, projekt: &str) -> JsonWert {
        let paare =
            [("zeit", JsonWert::Komma(zeit)), ("art", JsonWert::Text(art.to_owned())), ("projekt", JsonWert::Text(projekt.to_owned())), ("text", JsonWert::Text(Self::kuerzen(text).to_owned()))];
        JsonWert::Tafel(paare.into_iter().map(|(name, wert)| (name.to_owned(), wert)).collect())
    }

    fn kuerzen(text: &str) -> &str {
        text.char_indices().nth(Self::KUERZE).map_or(text, |(stelle, _)| &text[..stelle])
    }

    fn lesen(&self, anzahl: usize, arten: Option<&[&str]>) -> Vec<JsonWert> {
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

    fn zeilen(text: &str) -> Vec<&str> {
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

    fn feld<'a>(eintrag: &'a JsonWert, name: &str) -> Option<&'a JsonWert> {
        eintrag.feld(name)
    }

    fn zeit(eintrag: &JsonWert) -> f64 {
        match Self::feld(eintrag, "zeit") {
            Some(JsonWert::Komma(zeit)) => *zeit,
            Some(JsonWert::Ganz(ziffern)) => ziffern.parse().unwrap_or(0.0),
            Some(JsonWert::Wahrheit(wahr)) => f64::from(u8::from(*wahr)),
            _ => 0.0,
        }
    }
}

struct Briefkasten {
    ordner: PathBuf,
}

impl Briefkasten {
    const ENDUNG: &'static [u8] = b".json";
    const NANOREST: u64 = 1_000_000;
    const VERSUCHE: u64 = 1_000;

    fn neu(ordner: impl Into<PathBuf>) -> Self {
        Self { ordner: ordner.into() }
    }

    fn einwerfen(&self, daten: &JsonWert) -> io::Result<PathBuf> {
        self.einwerfen_um(SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default(), daten)
    }

    fn einwerfen_um(&self, zeit: Duration, daten: &JsonWert) -> io::Result<PathBuf> {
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

    fn briefe(&self) -> io::Result<Vec<Brief>> {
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

    fn sichtbar(name: &OsStr) -> bool {
        let roh = name.as_bytes();
        !roh.starts_with(b".") && roh.ends_with(Self::ENDUNG)
    }
}

struct Brief {
    pfad: PathBuf,
    inhalt: Result<Vec<(String, JsonWert)>, String>,
}

impl Brief {
    fn lesen(pfad: PathBuf) -> Self {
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

    fn name(&self) -> String {
        let roh = self.pfad.file_name().map(OsStr::to_string_lossy).unwrap_or_default();
        roh.chars().map(|zeichen| if zeichen.is_control() { zeichen.escape_default().collect() } else { zeichen.to_string() }).collect()
    }

    fn zeile(&self) -> String {
        match &self.inhalt {
            Ok(paare) => format!("{}  {}", self.name(), JsonSchreiber::ZEILE.text(&JsonWert::Tafel(paare.clone()))),
            Err(grund) => format!("{}  Lesefehler: {grund}", self.name()),
        }
    }
}

#[cfg_attr(not(test), expect(dead_code))]
struct Projektliste {
    datei: PathBuf,
    daten: JsonWert,
}

#[cfg_attr(not(test), expect(dead_code))]
impl Projektliste {
    const GRENZE: usize = 12;
    const CHAT: &'static str = "chat";
    const CHAT_BUDGET: f64 = 10.0;
    const GESAMT: f64 = 200.0;
    const GESAMT_GRENZE: f64 = 10_000.0;
    const KNAPP: f64 = 1e-9;
    const RECHT: u32 = 0o644;
    const KENNUNG_LAENGE: usize = 40;
    const NAME_LAENGE: usize = 40;
    const NAME_ZEICHEN: &'static str = "ÄÖÜäöüß";
    const TEILUNGEN: &'static [&'static str] = &["tag", "woche", "monat"];
    const WEGE: &'static [(&'static str, &'static str)] = &[("rust", "Rust"), ("rust-wasm", "Rust + WebAssembly"), ("python", "Python"), ("javascript", "Vanilla JS")];
    const UMLAUTE: &'static [(char, &'static str)] = &[('ä', "ae"), ('ö', "oe"), ('ü', "ue"), ('ß', "ss")];

    fn start() -> Vec<(String, JsonWert)> {
        vec![("projekte".to_owned(), JsonWert::Tafel(Vec::new())), ("chat_budget".to_owned(), JsonWert::Komma(Self::CHAT_BUDGET))]
    }

    fn laden() -> Self {
        Self::oeffnen(Ort::fest(Ort::PROJEKTLISTE))
    }

    fn oeffnen(datei: &Path) -> Self {
        Self { datei: datei.to_path_buf(), daten: JsonWert::Tafel(JsonLeser::datei_tafel::<Self>(datei).unwrap_or_else(Self::start)) }
    }

    fn projekte(&self) -> &[(String, JsonWert)] {
        match self.daten.feld("projekte") {
            Some(JsonWert::Tafel(paare)) => paare,
            _ => &[],
        }
    }

    fn eintrag(&self, kennung: &str) -> Option<&JsonWert> {
        self.daten.feld("projekte").and_then(|projekte| projekte.feld(kennung))
    }

    fn eintrag_mut(&mut self, kennung: &str) -> io::Result<&mut JsonWert> {
        self.daten
            .feld_mut("projekte")
            .and_then(|projekte| projekte.feld_mut(kennung))
            .filter(|eintrag| matches!(eintrag, JsonWert::Tafel(_)))
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, format!("Projekt fehlt: {kennung}")))
    }

    fn anmeldung(&self, neu: &JsonWert) -> Anmeldung {
        Anmeldung { neu: neu.clone(), kennungen: self.projekte().iter().map(|(kennung, _)| kennung.clone()).collect() }
    }

    fn pruefen(&self, neu: &JsonWert) -> Vec<&'static str> {
        self.anmeldung(neu).broken()
    }

    fn leer(zeichen: char) -> bool {
        zeichen.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&zeichen)
    }

    fn wort(wert: Option<&JsonWert>) -> String {
        match wert {
            None => String::new(),
            Some(JsonWert::Text(text)) => text.clone(),
            Some(JsonWert::Nichts) => "None".to_owned(),
            Some(JsonWert::Wahrheit(wahr)) => (if *wahr { "True" } else { "False" }).to_owned(),
            Some(anders) => JsonSchreiber::ZEILE.text(anders),
        }
    }

    fn zahl(wert: &JsonWert) -> Option<f64> {
        match wert {
            JsonWert::Wahrheit(wahr) => Some(f64::from(u8::from(*wahr))),
            JsonWert::Ganz(ziffern) => ziffern.parse().ok(),
            JsonWert::Komma(zahl) => Some(*zahl),
            JsonWert::Text(text) => Self::zahl_aus_text(text),
            JsonWert::Nichts | JsonWert::Liste(_) | JsonWert::Tafel(_) => None,
        }
    }

    fn zahl_aus_text(text: &str) -> Option<f64> {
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

    fn runden(zahl: f64) -> f64 {
        Self::runden_auf(zahl, 2)
    }

    fn runden_auf(zahl: f64, stellen: usize) -> f64 {
        if !zahl.is_finite() {
            return zahl;
        }
        format!("{zahl:.stellen$}").parse().unwrap_or(zahl)
    }

    fn betrag(wert: &JsonWert) -> Option<f64> {
        Self::zahl(wert).map(Self::runden).filter(|zahl| (1.0..=Self::GESAMT_GRENZE).contains(zahl))
    }

    fn slug(titel: &str) -> String {
        let mut uebersetzt = String::with_capacity(titel.len());
        for zeichen in titel.to_lowercase().chars() {
            match Self::UMLAUTE.iter().find(|(umlaut, _)| *umlaut == zeichen) {
                Some((_, ersatz)) => uebersetzt.push_str(ersatz),
                None => uebersetzt.push(zeichen),
            }
        }
        Self::kennung(&uebersetzt)
    }

    fn kennung(repo: &str) -> String {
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

    fn kennungszeichen(zeichen: char) -> bool {
        zeichen.is_ascii_lowercase() || zeichen.is_ascii_digit() || zeichen == '-'
    }

    fn kennung_passt(kennung: &str) -> bool {
        kennung.chars().next().is_some_and(|erstes| erstes != '-' && Self::kennungszeichen(erstes)) && kennung.len() <= Self::KENNUNG_LAENGE && kennung.chars().all(Self::kennungszeichen)
    }

    fn repo_passt(repo: &str) -> bool {
        let Some((besitzer, name)) = repo.split_once('/') else { return false };
        (1..=39).contains(&besitzer.len())
            && besitzer.bytes().all(|zeichen| zeichen.is_ascii_alphanumeric() || zeichen == b'-')
            && (1..=100).contains(&name.len())
            && name.bytes().all(|zeichen| zeichen.is_ascii_alphanumeric() || matches!(zeichen, b'.' | b'_' | b'-'))
    }

    fn name_passt(name: &str) -> bool {
        let buchstabe = |zeichen: char| zeichen.is_ascii_alphanumeric() || Self::NAME_ZEICHEN.contains(zeichen);
        let mut zeichen = name.chars();
        zeichen.next().is_some_and(buchstabe) && name.chars().count() <= Self::NAME_LAENGE && zeichen.all(|folgt| buchstabe(folgt) || matches!(folgt, ' ' | '.' | '_' | '-'))
    }

    fn budget(&self, konto: &str) -> f64 {
        if konto == Self::CHAT {
            return self.daten.feld("chat_budget").and_then(Self::zahl).unwrap_or(Self::CHAT_BUDGET);
        }
        self.eintrag(konto).and_then(|eintrag| eintrag.feld("budget")).and_then(Self::zahl).unwrap_or(0.0)
    }

    fn gesamt(&self) -> f64 {
        self.daten.feld("gesamt_budget").and_then(Self::zahl).unwrap_or_else(|| Self::GESAMT.max(self.reserviert(None)))
    }

    fn reserviert(&self, ohne: Option<&str>) -> f64 {
        Self::runden(self.projekte().iter().filter(|(kennung, _)| Some(kennung.as_str()) != ohne).map(|(_, eintrag)| eintrag.feld("budget").and_then(Self::zahl).unwrap_or(0.0)).sum())
    }

    fn frei(&self, ohne: Option<&str>) -> f64 {
        Self::runden((self.gesamt() - self.reserviert(ohne)).max(0.0))
    }

    fn passt(&self, konto: Option<&str>, betrag: f64) -> Option<String> {
        let frei = self.frei(konto);
        (betrag > frei + Self::KNAPP).then(|| format!("Im Gesamtbudget sind nur noch {frei:.2} $ frei"))
    }

    fn teilung(&self, konto: &str) -> &'static str {
        let gesetzt = match self.eintrag(konto).and_then(|eintrag| eintrag.feld("teilung")) {
            Some(JsonWert::Text(teilung)) => Self::TEILUNGEN.iter().find(|bekannt| **bekannt == teilung.as_str()),
            _ => None,
        };
        gesetzt.copied().unwrap_or(Self::TEILUNGEN[0])
    }

    fn speichern(&self) -> io::Result<()> {
        JsonSchreiber::DATEI.ablegen_mit(&self.datei, &self.daten, Some(Self::RECHT))
    }

    fn anlegen(&mut self, neu: &JsonWert) -> Result<String, String> {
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

    fn aendern(&mut self, kennung: &str, titel: &str, budget: f64) -> io::Result<()> {
        let eintrag = self.eintrag_mut(kennung)?;
        eintrag.setzen("titel", JsonWert::Text(titel.to_owned()));
        eintrag.setzen("budget", JsonWert::Komma(budget));
        self.speichern()
    }

    fn streichen(&mut self, kennung: &str) -> io::Result<()> {
        if let Some(JsonWert::Tafel(projekte)) = self.daten.feld_mut("projekte") {
            projekte.retain(|(vorhanden, _)| vorhanden != kennung);
        }
        self.speichern()
    }

    fn budget_setzen(&mut self, konto: &str, betrag: f64, teilung: Option<&str>) -> io::Result<()> {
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

    fn gesamt_setzen(&mut self, betrag: f64) -> io::Result<bool> {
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
}

#[cfg_attr(not(test), expect(dead_code))]
struct Anmeldung {
    neu: JsonWert,
    kennungen: Vec<String>,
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

#[cfg_attr(not(test), expect(dead_code))]
impl Anmeldung {
    const NAME_KURZ: usize = 2;
    const IDEE_KURZ: usize = 10;
    const IDEE_LANG: usize = 2000;

    fn gruendung(&self) -> Option<&JsonWert> {
        self.neu.feld("gruendung")
    }

    fn titel(&self) -> String {
        Projektliste::wort(self.neu.feld("titel")).trim_matches(Projektliste::leer).to_owned()
    }

    fn github(&self) -> String {
        Projektliste::wort(self.neu.feld("github"))
    }

    fn kennung(&self) -> String {
        Projektliste::kennung(&self.github())
    }
}

#[cfg_attr(not(test), expect(dead_code))]
struct KiKasse {
    konto: String,
    datei: PathBuf,
    zeit: i64,
    daten: JsonWert,
    andere: Vec<JsonWert>,
}

#[cfg_attr(not(test), expect(dead_code))]
impl KiKasse {
    const REPARATUREN_JE_TAG: u32 = 30;
    const STELLEN: usize = 4;
    const WOCHE: i64 = 7;
    const TAG: &'static str = "tag";
    const WOCHENTEILUNG: &'static str = "woche";

    fn fuer(ort: &Ort, konto: &str) -> Self {
        let datei = ort.kasse();
        let andere: Vec<PathBuf> = Ort::KASSEN.iter().map(|(_, kasse)| Ort::fest(kasse)).filter(|kasse| *kasse != datei).map(Path::to_path_buf).collect();
        Self::oeffnen(datei, &andere, konto, Uhr::jetzt() as i64)
    }

    fn oeffnen(datei: &Path, andere: &[PathBuf], konto: &str, zeit: i64) -> Self {
        let monat = Uhr::monattext(Uhr::ortstag(zeit));
        Self { konto: konto.to_owned(), datei: datei.to_path_buf(), zeit, daten: Self::laden(datei, &monat), andere: andere.iter().map(|quelle| Self::laden(quelle, &monat)).collect() }
    }

    fn laden(datei: &Path, monat: &str) -> JsonWert {
        let daten = JsonWert::Tafel(JsonLeser::datei_tafel::<Self>(datei).unwrap_or_default());
        let passt = matches!(daten.feld("monat"), Some(JsonWert::Text(gelesen)) if gelesen == monat) && matches!(daten.feld("konten"), Some(JsonWert::Tafel(_)));
        if passt { daten } else { Self::leere_kasse(monat) }
    }

    fn leere_kasse(monat: &str) -> JsonWert {
        JsonWert::Tafel(vec![("monat".to_owned(), JsonWert::Text(monat.to_owned())), ("konten".to_owned(), JsonWert::Tafel(Vec::new()))])
    }

    fn leer() -> JsonWert {
        JsonWert::Tafel(vec![("kosten".to_owned(), JsonWert::Komma(0.0)), ("tage".to_owned(), JsonWert::Tafel(Vec::new())), ("reparaturen".to_owned(), JsonWert::Tafel(Vec::new()))])
    }

    fn heute(&self) -> i64 {
        Uhr::ortstag(self.zeit)
    }

    fn monat(&self) -> String {
        Uhr::monattext(self.heute())
    }

    fn tag(&self) -> String {
        Uhr::tagtext(self.heute())
    }

    fn monatsende(&self) -> i64 {
        Uhr::naechster_monat(self.heute())
    }

    fn wochenstart(&self) -> i64 {
        let heute = self.heute();
        (heute - Uhr::wochentag(heute)).max(Uhr::monatsanfang(heute))
    }

    fn wochenende(&self) -> i64 {
        let start = self.wochenstart();
        (start + Self::WOCHE - Uhr::wochentag(start)).min(self.monatsende())
    }

    fn sperren(&self) -> io::Result<fs::File> {
        let sperre = fs::OpenOptions::new().write(true).create(true).truncate(true).open(self.datei.with_extension("lock"))?;
        sperre.lock()?;
        Ok(sperre)
    }

    fn speichern(&self) -> io::Result<()> {
        JsonSchreiber::KASSE.ablegen(&self.datei, &self.daten)
    }

    fn buchen(&mut self, betrag: f64, reparatur: bool) -> io::Result<()> {
        self.buchen_um(Uhr::jetzt() as i64, betrag, reparatur)
    }

    fn buchen_um(&mut self, zeit: i64, betrag: f64, reparatur: bool) -> io::Result<()> {
        self.zeit = zeit;
        let _sperre = self.sperren()?;
        self.daten = Self::laden(&self.datei, &self.monat());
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

    fn tafel<'a>(konto: &'a mut JsonWert, name: &str) -> io::Result<&'a mut JsonWert> {
        if !matches!(konto.feld(name), Some(JsonWert::Tafel(_))) {
            konto.setzen(name, JsonWert::Tafel(Vec::new()));
        }
        konto.feld_mut(name).ok_or_else(|| io::Error::other(format!("Konto ohne {name}")))
    }

    fn plus_eins(wert: Option<&JsonWert>) -> JsonWert {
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

    fn streichen(&mut self) -> io::Result<()> {
        let _sperre = self.sperren()?;
        self.daten = Self::laden(&self.datei, &self.monat());
        let Some(JsonWert::Tafel(konten)) = self.daten.feld_mut("konten") else { return Ok(()) };
        let Some(stelle) = konten.iter().position(|(name, _)| *name == self.konto) else { return Ok(()) };
        if matches!(konten.remove(stelle).1, JsonWert::Nichts) {
            return Ok(());
        }
        self.speichern()
    }

    fn kassen(&self) -> impl Iterator<Item = &JsonWert> {
        std::iter::once(&self.daten).chain(&self.andere)
    }

    fn konten<'a>(&'a self, konto: &'a str) -> impl Iterator<Item = &'a JsonWert> {
        self.kassen().filter_map(move |kasse| kasse.feld("konten")?.feld(konto))
    }

    fn zahl(wert: Option<&JsonWert>) -> f64 {
        match wert {
            Some(JsonWert::Wahrheit(wahr)) => f64::from(u8::from(*wahr)),
            Some(JsonWert::Ganz(ziffern)) => ziffern.parse().unwrap_or(0.0),
            Some(JsonWert::Komma(zahl)) => *zahl,
            _ => 0.0,
        }
    }

    fn wahr(wert: &JsonWert) -> bool {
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

    fn summe(werte: impl Iterator<Item = f64>) -> f64 {
        let (mut summe, mut ausgleich) = (0.0_f64, 0.0_f64);
        for wert in werte {
            let neu = summe + wert;
            ausgleich += if summe.abs() >= wert.abs() { (summe - neu) + wert } else { (wert - neu) + summe };
            summe = neu;
        }
        if ausgleich != 0.0 && ausgleich.is_finite() { summe + ausgleich } else { summe }
    }

    fn positiv(zahl: f64) -> f64 {
        if zahl > 0.0 { zahl } else { 0.0 }
    }

    fn budget(&self, liste: &Projektliste) -> f64 {
        liste.budget(&self.konto)
    }

    fn monat_kosten(&self, konto: Option<&str>) -> f64 {
        Self::summe(self.konten(konto.unwrap_or(&self.konto)).map(|eintrag| Self::zahl(eintrag.feld("kosten"))))
    }

    fn am_tag(&self, art: &str, tag: &str) -> f64 {
        Self::summe(self.konten(&self.konto).map(|eintrag| Self::zahl(eintrag.feld(art).and_then(|tage| tage.feld(tag)))))
    }

    fn heute_kosten(&self) -> f64 {
        self.am_tag("tage", &self.tag())
    }

    fn heute_reparaturen(&self) -> f64 {
        self.am_tag("reparaturen", &self.tag())
    }

    fn gesamt(&self) -> f64 {
        Self::summe(
            self.kassen()
                .filter_map(|kasse| match kasse.feld("konten") {
                    Some(JsonWert::Tafel(konten)) => Some(konten.iter().map(|(_, eintrag)| Self::zahl(eintrag.feld("kosten")))),
                    _ => None,
                })
                .flatten(),
        )
    }

    fn echt(&self, console: &JsonWert) -> f64 {
        let gesamt = self.gesamt();
        let gilt =
            !console.feld("fehler").is_some_and(Self::wahr) && matches!(console.feld("monat"), Some(JsonWert::Text(monat)) if *monat == self.monat()) && console.feld("tower").is_some_and(Self::wahr);
        let tower = Self::zahl(console.feld("tower").and_then(|tower| tower.feld("kosten")));
        if gilt && tower > gesamt { tower } else { gesamt }
    }

    fn tagesgeld(&self, liste: &Projektliste) -> f64 {
        let resttage = (self.monatsende() - self.heute()).max(1);
        let frueher = self.monat_kosten(None) - self.heute_kosten();
        Self::positiv((self.budget(liste) - frueher) / resttage as f64)
    }

    fn woche_kosten(&self) -> f64 {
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

    fn wochengeld(&self, liste: &Projektliste) -> f64 {
        let start = self.wochenstart();
        let rest = (self.monatsende() - start).max(1);
        let woche = self.wochenende() - start;
        let frueher = self.monat_kosten(None) - self.woche_kosten();
        Self::positiv((self.budget(liste) - frueher) * woche as f64 / rest as f64)
    }

    fn teilung(&self, liste: &Projektliste) -> &'static str {
        if self.konto == Projektliste::CHAT { Self::TAG } else { liste.teilung(&self.konto) }
    }

    fn lage(&self, liste: &Projektliste) -> JsonWert {
        let komma = |zahl: f64| JsonWert::Komma(Projektliste::runden(zahl));
        let ganz = |zahl: i64| JsonWert::Ganz(zahl.to_string());
        let (heute, ende, start) = (self.heute(), self.monatsende(), self.wochenstart());
        let paare = [
            ("teilung", JsonWert::Text(self.teilung(liste).to_owned())),
            ("budget", komma(self.budget(liste))),
            ("monat", komma(self.monat_kosten(None))),
            ("heute", komma(self.heute_kosten())),
            ("tagesgeld", komma(self.tagesgeld(liste))),
            ("woche", komma(self.woche_kosten())),
            ("wochengeld", komma(self.wochengeld(liste))),
            ("rest", komma(Self::positiv(self.budget(liste) - self.monat_kosten(None)))),
            ("resttage", ganz((ende - heute).max(1))),
            ("datum", JsonWert::Text(self.tag())),
            ("monatstage", ganz(ende - Uhr::monatsanfang(heute))),
            ("wochentage", ganz(self.wochenende() - start)),
            ("wochenrest", ganz((ende - start).max(1))),
        ];
        JsonWert::Tafel(paare.into_iter().map(|(name, wert)| (name.to_owned(), wert)).collect())
    }

    fn sperre(&self, liste: &Projektliste, console: &JsonWert, reparatur: bool) -> Option<String> {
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
        if reparatur && self.heute_reparaturen() >= f64::from(Self::REPARATUREN_JE_TAG) {
            return Some(format!("heute schon {} Reparaturen, morgen geht es weiter", Self::REPARATUREN_JE_TAG));
        }
        None
    }
}

#[derive(Clone, Debug, PartialEq)]
struct Paket {
    version: String,
    downloads: i64,
    zeit: String,
}

#[cfg_attr(not(test), expect(dead_code))]
impl Paket {
    fn json(&self) -> JsonWert {
        JsonWert::Tafel(vec![
            ("version".into(), JsonWert::Text(self.version.clone())),
            ("downloads".into(), JsonWert::Ganz(self.downloads.to_string())),
            ("zeit".into(), JsonWert::Text(self.zeit.clone())),
        ])
    }
}

type Merker = HashMap<String, (f64, Option<Paket>)>;

struct Crates<A: Anfrage = Https> {
    anfrage: A,
    uhr: fn() -> f64,
    merker: Mutex<Merker>,
}

impl<A: Anfrage> Part for Crates<A> {
    type Level = Tier<2>;
    const NAME: &'static str = "Crates";
}

impl<A: Anfrage> Storage for Crates<A> {}

#[cfg_attr(not(test), expect(dead_code))]
impl Crates {
    fn neu() -> Self {
        Self::mit(Https, Uhr::jetzt)
    }
}

#[cfg_attr(not(test), expect(dead_code))]
impl<A: Anfrage> Crates<A> {
    const ADRESSE: &'static str = "https://crates.io/api/v1/crates/";
    const ALTER: f64 = 600.0;
    const ZEIT: Duration = Duration::from_secs(5);

    fn mit(anfrage: A, uhr: fn() -> f64) -> Self {
        Self { anfrage, uhr, merker: Mutex::new(HashMap::new()) }
    }

    fn merker(&self) -> MutexGuard<'_, Merker> {
        self.merker.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn paket(&self, name: &str) -> Option<Paket> {
        if let Some((zeit, wert)) = self.merker().get(name)
            && (self.uhr)() - zeit < Self::ALTER
        {
            return wert.clone();
        }
        let wert = self.holen(name);
        self.merker().insert(name.to_string(), ((self.uhr)(), wert.clone()));
        wert
    }

    fn holen(&self, name: &str) -> Option<Paket> {
        let gesuch = Gesuch::neu("GET", Self::adresse(name), Self::ZEIT).mit_kopf("User-Agent", "tower-pruefstrecke").mit_kopf("Accept", "application/json");
        let antwort = gesuch.schicken(&self.anfrage).ok().filter(Antwort::erfolg)?;
        let paket = Self::lesen(&antwort.inhalt);
        if paket.is_none() {
            Self::log("unlesbar", &[("wo", &gesuch.adresse), ("ergebnis", "keine Paketdaten")]);
        }
        paket
    }

    fn adresse(name: &str) -> String {
        let mut adresse = String::from(Self::ADRESSE);
        for byte in name.bytes() {
            if byte.is_ascii_alphanumeric() || b"_.-~/".contains(&byte) {
                adresse.push(char::from(byte));
            } else {
                let _ = write!(adresse, "%{byte:02X}");
            }
        }
        adresse
    }

    fn lesen(roh: &[u8]) -> Option<Paket> {
        let daten = JsonLeser::lesen(roh).ok()?;
        let paket = daten.feld("crate")?;
        if !matches!(paket, JsonWert::Tafel(_)) {
            return None;
        }
        Some(Paket { version: Self::text(paket.feld("max_version")?)?, downloads: Self::ganz(paket.feld("downloads")?)?, zeit: Self::text(paket.feld("updated_at")?)? })
    }

    fn text(wert: &JsonWert) -> Option<String> {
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

    fn ganz(wert: &JsonWert) -> Option<i64> {
        match wert {
            JsonWert::Wahrheit(wahr) => Some(i64::from(*wahr)),
            JsonWert::Ganz(ziffern) => ziffern.parse().ok(),
            JsonWert::Komma(zahl) if zahl.is_finite() && zahl.trunc() >= -(2.0_f64.powi(63)) && zahl.trunc() < 2.0_f64.powi(63) => Some(zahl.trunc() as i64),
            JsonWert::Text(text) => Self::zahltext(text),
            _ => None,
        }
    }

    fn zahltext(text: &str) -> Option<i64> {
        Fassung::ganzzahl(text).and_then(|zahl| i64::try_from(zahl).ok())
    }
}

struct Raeumer {
    kennung: String,
    bekannt: bool,
}

impl Part for Raeumer {
    type Level = Tier<2>;
    const NAME: &'static str = "Raeumer";
    const RULES: &'static [Rule<Self>] =
        &[Rule { text: "Die Kennung ist gültig", holds: |raeumer| Raeumer::gueltig(&raeumer.kennung) }, Rule { text: "Das Projekt ist von der Liste genommen", holds: |raeumer| !raeumer.bekannt }];
}

impl Storage for Raeumer {}

impl Raeumer {
    const LAENGE: usize = 40;

    fn gueltig(kennung: &str) -> bool {
        let kern = kennung.strip_suffix('\n').unwrap_or(kennung);
        let mut zeichen = kern.chars();
        zeichen.next().is_some_and(|erstes| erstes.is_ascii_lowercase() || erstes.is_ascii_digit())
            && kern.chars().count() <= Self::LAENGE
            && zeichen.all(|weiter| weiter.is_ascii_lowercase() || weiter.is_ascii_digit() || weiter == '-')
    }

    fn ordner(&self, basis: &Path) -> io::Result<usize> {
        let ziel = basis.join(&self.kennung);
        if ziel.parent() != Some(basis) || !fs::symlink_metadata(&ziel).is_ok_and(|art| art.is_dir()) {
            return Ok(0);
        }
        fs::remove_dir_all(&ziel)?;
        Ok(1)
    }
}

struct Stand {
    datei: PathBuf,
    daten: Vec<(String, JsonWert)>,
}

impl Stand {
    const OFFEN: &'static [&'static str] = &["wartet", "nacharbeit", "frage", "läuft"];
    const RECHT: u32 = 0o644;

    fn oeffnen(datei: &Path) -> Self {
        Self { datei: datei.to_path_buf(), daten: JsonLeser::datei_tafel::<Self>(datei).unwrap_or_default() }
    }

    fn projekt(&self, kennung: &str) -> JsonWert {
        match self.daten.iter().find(|(name, _)| name == kennung) {
            Some((_, JsonWert::Tafel(paare))) => JsonWert::Tafel(paare.clone()),
            _ => JsonWert::Tafel(Vec::new()),
        }
    }

    fn status(eintrag: &JsonWert) -> Option<&str> {
        match eintrag.feld("status") {
            Some(JsonWert::Text(status)) => Some(status),
            _ => None,
        }
    }

    fn offen(&self, kennung: &str) -> bool {
        Self::status(&self.projekt(kennung)).is_some_and(|status| Self::OFFEN.contains(&status))
    }

    fn setzen(&mut self, kennung: &str, mut eintrag: JsonWert, zeit: f64) -> io::Result<()> {
        eintrag.setzen("zeit", JsonWert::Komma(zeit));
        match self.daten.iter_mut().find(|(name, _)| name == kennung) {
            Some(paar) => paar.1 = eintrag,
            None => self.daten.push((kennung.to_owned(), eintrag)),
        }
        JsonSchreiber::DATEI.ablegen_mit(&self.datei, &JsonWert::Tafel(self.daten.clone()), Some(Self::RECHT))
    }
}

struct Anweisung {
    text: String,
    vorhanden: usize,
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

struct Anweisungen {
    datei: PathBuf,
}

#[cfg_attr(not(test), expect(dead_code))]
impl Anweisungen {
    const GRENZE: usize = 30;
    const KENNUNG: usize = 10;
    const KOPF: &'static str = "Feste Anweisungen des Nutzers, immer einhalten:";

    fn neu() -> Self {
        Self::oeffnen(Ort::fest(Ort::ANWEISUNGEN))
    }

    fn oeffnen(datei: &Path) -> Self {
        Self { datei: datei.to_path_buf() }
    }

    fn alle(&self) -> Vec<JsonWert> {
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

    fn speichern(&self, liste: Vec<JsonWert>) -> io::Result<()> {
        JsonSchreiber::DATEI.ablegen(&self.datei, &JsonWert::Liste(liste))
    }

    fn pruefen(&self, text: &str) -> Vec<&'static str> {
        Anweisung { text: text.to_owned(), vorhanden: self.alle().len() }.broken()
    }

    fn hinzufuegen(&self, text: &str, zeit: f64) -> Result<JsonWert, String> {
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

    fn entfernen(&self, kennung: &str) -> io::Result<Option<JsonWert>> {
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

    fn als_text(&self) -> String {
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

struct Warteschlange {
    datei: PathBuf,
}

#[cfg_attr(not(test), expect(dead_code))]
impl Warteschlange {
    const GRENZE: usize = 20;

    fn neu() -> Self {
        Self::oeffnen(Ort::fest(Ort::WARTESCHLANGE))
    }

    fn oeffnen(datei: &Path) -> Self {
        Self { datei: datei.to_path_buf() }
    }

    fn lesen(&self) -> Vec<(String, JsonWert)> {
        JsonLeser::datei_tafel::<Self>(&self.datei).unwrap_or_default()
    }

    fn projekt(&self, kennung: &str) -> Vec<JsonWert> {
        Self::liste(JsonWert::Tafel(self.lesen()).feld(kennung))
    }

    fn liste(wert: Option<&JsonWert>) -> Vec<JsonWert> {
        match wert {
            Some(JsonWert::Liste(liste)) => liste.clone(),
            _ => Vec::new(),
        }
    }

    fn aendern<T>(&self, kennung: &str, wie: impl FnOnce(&mut Vec<JsonWert>) -> T) -> io::Result<T> {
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

    fn anhaengen(&self, kennung: &str, auftrag: JsonWert) -> io::Result<usize> {
        self.aendern(kennung, |schlange| {
            if schlange.len() >= Self::GRENZE {
                return 0;
            }
            schlange.push(auftrag);
            schlange.len()
        })
    }

    fn nehmen(&self, kennung: &str) -> io::Result<Option<JsonWert>> {
        self.aendern(kennung, |schlange| if schlange.is_empty() { None } else { Some(schlange.remove(0)) })
    }
}

parts!(Storage = 2: Database, Zustand, Tagebuch, Briefkasten, Brief, Projektliste, KiKasse, Paket, Stand, Anweisungen, Warteschlange);

#[cfg_attr(not(test), expect(dead_code))]
struct Projekt {
    kennung: String,
    ordner: PathBuf,
    regeln: PathBuf,
    programm: PathBuf,
    eintrag: JsonWert,
    bekannt: bool,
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
    const STATUS: &'static str = "target/strecke/status.json";
    const PRUEFUNG: &'static str = "tools/pruefung.py";
    const PRUEFUNG_STATUS: &'static str = "target/pruefung/status.json";
    const REGELDATEI: &'static str = "CLAUDE.md";
    const REGELN_NEU: &'static str = "CLAUDE.md.neu";
    const MANIFEST: &'static str = "Cargo.toml";
    const ZWEIG: &'static str = "main";
    const RECHT: u32 = 0o644;
    const EIGENE: &'static [(&'static str, &'static str, bool)] = &[("werft", "selbst", true)];
    const PLATZHALTER: [char; 3] = ['*', '?', '['];

    fn neu(kennung: &str) -> Self {
        let programm = env::current_exe().unwrap_or_else(|_| Path::new(Ort::PROGRAMM).join("werft"));
        Self::aus(&Projektliste::laden(), kennung, Ort::fest(Ort::PROJEKTE), Ort::fest(Ort::REGELN), programm)
    }

    fn aus(liste: &Projektliste, kennung: &str, projekte: &Path, regeln: &Path, programm: PathBuf) -> Self {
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

    fn titel(&self) -> String {
        match self.eintrag.feld("titel") {
            None => self.kennung.clone(),
            wert => Projektliste::wort(wert),
        }
    }

    fn budget(&self) -> f64 {
        self.eintrag.feld("budget").and_then(Projektliste::zahl).unwrap_or(0.0)
    }

    fn eigene_pruefung(&self) -> bool {
        self.ordner.join(Self::PRUEFUNG).is_file()
    }

    fn befehl(&self) -> Vec<OsString> {
        if let Some(befehl) = self.eintrag.feld("befehl") {
            let JsonWert::Liste(teile) = befehl else { return Vec::new() };
            return teile.iter().map(|teil| OsString::from(Projektliste::wort(Some(teil)))).collect();
        }
        if self.eigene_pruefung() {
            return ["uv", "run", "--no-project", "python", Self::PRUEFUNG, "nightly"].into_iter().map(OsString::from).collect();
        }
        vec![self.programm.clone().into_os_string(), OsString::from("standard")]
    }

    fn statusdatei(&self) -> PathBuf {
        if let Some(JsonWert::Text(status)) = self.eintrag.feld("status") {
            return self.ordner.join(status);
        }
        self.ordner.join(if self.eigene_pruefung() { Self::PRUEFUNG_STATUS } else { Self::STATUS })
    }

    fn pruefungen(&self) -> JsonWert {
        JsonLeser::datei_tafel::<Self>(&self.statusdatei()).map(JsonWert::Tafel).and_then(|status| status.feld("checks").cloned()).unwrap_or(JsonWert::Tafel(Vec::new()))
    }

    fn repo(&self) -> Option<&str> {
        match self.eintrag.feld("github") {
            Some(JsonWert::Text(repo)) if !repo.is_empty() => Some(repo),
            _ => None,
        }
    }

    fn selbst(&self) -> bool {
        self.eintrag.feld("selbst").is_some_and(KiKasse::wahr)
    }

    fn holen(&self) -> Result<bool, Fehlschlag> {
        self.holen_mit(&Git::neu(&self.ordner, None))
    }

    fn holen_mit<P: Prozess>(&self, git: &Git<P>) -> Result<bool, Fehlschlag> {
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

    fn regelwerk(&self) -> PathBuf {
        self.regeln.join(format!("{}.md", self.kennung))
    }

    fn text(datei: &Path) -> io::Result<String> {
        fs::read(datei).map(|roh| String::from_utf8_lossy(&roh).into_owned())
    }

    fn gefuellt(text: &str) -> bool {
        !text.trim_matches(Projektliste::leer).is_empty()
    }

    fn regeln_sichern(&self) -> bool {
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

    fn sichern(&self, regelwerk: &Path) -> io::Result<(bool, bool)> {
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

    fn regeln_lesen(&self) -> String {
        [self.regelwerk(), self.ordner.join(Self::REGELDATEI)].iter().find_map(|pfad| Self::text(pfad).ok()).unwrap_or_default()
    }

    fn regeln_einspielen(&self) -> io::Result<()> {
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

    fn manifest(ordner: &Path, relativ: &Path) -> Result<JsonWert, String> {
        let datei = ordner.join(relativ);
        let text = fs::read_to_string(&datei).map_err(|grund| format!("{} nicht lesbar: {grund}", datei.display()))?;
        TomlLeser::lesen(&text).map_err(|grund| format!("{} ist kein gültiges TOML: {grund}", datei.display()))
    }

    fn pakete(ordner: &Path) -> Result<(Vec<String>, Vec<String>), String> {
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

    fn suchen(ordner: &Path, muster: &str) -> Vec<PathBuf> {
        let mut treffer = vec![ordner.to_path_buf()];
        for teil in muster.split('/').filter(|teil| !teil.is_empty() && *teil != ".") {
            treffer = treffer.iter().flat_map(|basis| Self::stufe(basis, teil)).collect();
        }
        treffer.sort();
        treffer.dedup();
        treffer
    }

    fn stufe(basis: &Path, teil: &str) -> Vec<PathBuf> {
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

    fn unterordner(basis: &Path) -> Vec<PathBuf> {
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

    fn passt(name: &str, muster: &str) -> bool {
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

    fn zeichen_passt(muster: &[char], zeiger: usize, zeichen: char) -> Option<usize> {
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

    fn menge(muster: &[char], zeiger: usize, zeichen: char) -> Option<(usize, bool)> {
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

struct Momentaufnahme {
    ordner: PathBuf,
}

#[cfg_attr(not(test), expect(dead_code))]
impl Momentaufnahme {
    fn lesen(ordner: &Path, kennung: &str) -> JsonWert {
        fs::read(ordner.join(format!("{kennung}.json"))).ok().and_then(|inhalt| JsonLeser::lesen(&inhalt).ok()).unwrap_or(JsonWert::Tafel(Vec::new()))
    }

    fn punkte(wert: Option<&JsonWert>, zeile: impl Fn(&JsonWert) -> String) -> String {
        match wert {
            Some(JsonWert::Liste(eintraege)) => eintraege.iter().map(|eintrag| format!("- {}", zeile(eintrag))).collect::<Vec<_>>().join("\n"),
            _ => String::new(),
        }
    }

    fn oder(text: String, sonst: &str) -> String {
        if text.is_empty() { sonst.to_owned() } else { text }
    }

    fn ueberblick(&self, kennung: &str) -> String {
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

struct Roadmap {
    ordner: PathBuf,
}

#[cfg_attr(not(test), expect(dead_code))]
impl Roadmap {
    fn kurz(&self, kennung: &str) -> String {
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

struct Chronist;

#[cfg_attr(not(test), expect(dead_code))]
impl Chronist {
    const EINTRAG: &'static str = concat!(
        "Schreibe für den CHANGELOG eines Softwareprojekts die Punkte zu einer neuen Version.\nTitel: {titel}\n\n",
        "Geänderte Dateien:\n{dateien}\n\nBericht der KI:\n{bericht}\n\nAntworte nur mit 1 bis 4 Zeilen, jede ",
        "beginnt mit \"- \". Jede Zeile ist ein kurzer, klarer Satz auf Deutsch für Nutzer des Projekts: was neu ",
        "ist, was repariert wurde, was sich ändert. Nichts über den Tower, die KI oder Tests der Prüfstrecke."
    );
    const OHNE_WERKZEUGE: &'static str = "Bash,Edit,Write,MultiEdit,NotebookEdit,WebFetch,WebSearch,Task,Read,Glob,Grep,TodoWrite";
    const DATEIEN: usize = 60;
    const BERICHT: usize = 4000;
    const PUNKTE: usize = 4;
    const PUNKT: usize = 220;

    fn auftrag(titel: &str, unterschied: &str, bericht: &str) -> String {
        let dateien: Vec<&str> = unterschied
            .lines()
            .filter_map(|zeile| zeile.strip_prefix("diff --git a/"))
            .filter_map(|rest| rest.split(char::is_whitespace).next().filter(|datei| !datei.is_empty()))
            .take(Self::DATEIEN)
            .collect();
        let dateien = if dateien.is_empty() { "keine".to_owned() } else { dateien.join("\n") };
        Vorlage::fuellen(Self::EINTRAG, &[("titel", titel), ("dateien", &dateien), ("bericht", &Vorlage::ende(bericht, Self::BERICHT))])
    }

    fn punkte(antwort: &str) -> Vec<String> {
        antwort.lines().map(str::trim).filter(|zeile| zeile.starts_with("- ")).map(|zeile| Vorlage::anfang(zeile[2..].trim(), Self::PUNKT)).take(Self::PUNKTE).collect()
    }
}

struct Kassenlage {
    kasse: KiKasse,
    liste: Projektliste,
    console: JsonWert,
}

#[cfg_attr(not(test), expect(dead_code))]
impl Kassenlage {
    fn sperre(&self, reparatur: bool) -> Option<String> {
        self.kasse.sperre(&self.liste, &self.console, reparatur)
    }
}

struct Bauteil {
    auftrag: String,
    teil: String,
    versuche: u32,
    grund: String,
    vorher: String,
}

struct Kiarbeit {
    kopie: PathBuf,
    ziel: PathBuf,
    stempel: String,
    verlauf: Option<PathBuf>,
    stufen: Vec<String>,
}

#[derive(Clone, Debug, PartialEq)]
struct Sichtung {
    art: String,
    schwer: bool,
    grund: String,
    kosten: f64,
}

#[derive(Clone, Debug, PartialEq)]
struct Abschluss {
    name: String,
    gruen: bool,
    nachpruefung: String,
    patch: bool,
    titel: String,
}

#[derive(Clone, Debug, PartialEq)]
enum Kiergebnis {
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

struct KiHilfe<K: Ki = Claude, P: Prozess = Prozesse> {
    ki: K,
    schluessel: PathBuf,
    sperre: PathBuf,
    jetzt: fn() -> f64,
    prozess: P,
    orte: Kiorte,
}

impl<K: Ki, P: Prozess> Part for KiHilfe<K, P> {
    type Level = Tier<3>;
    const NAME: &'static str = "KiHilfe";
}

impl<K: Ki, P: Prozess> Domain for KiHilfe<K, P> {}

#[cfg_attr(not(test), expect(dead_code))]
impl KiHilfe {
    fn neu(ort: &Ort) -> Self {
        Self::mit(Claude::neu(), ort.schluessel(), PathBuf::from(Ort::ANTHROPIC_SPERRE), Uhr::jetzt).mit_werkstatt(Prozesse, Kiorte::neu(ort.heim()))
    }
}

#[cfg_attr(not(test), expect(dead_code))]
impl<K: Ki> KiHilfe<K> {
    fn mit(ki: K, schluessel: PathBuf, sperre: PathBuf, jetzt: fn() -> f64) -> Self {
        Self { ki, schluessel, sperre, jetzt, prozess: Prozesse, orte: Kiorte::neu(Path::new(Ort::STANDARDHEIM)) }
    }
}

#[cfg_attr(not(test), expect(dead_code))]
impl<K: Ki, P: Prozess> KiHilfe<K, P> {
    const NEUER_TAG: f64 = 86_400.0;
    const WERKZEUGE: &'static str = "Read,Edit,Write,Glob,Grep,Bash(cargo:*),Bash(uv:*),Bash(python3:*)";
    const SCHLUESSELDATEI: &'static str = "anthropic-key";
    const PROJEKTE: &'static str = "projekte";
    const MELDUNG: usize = 500;
    const KURZ: usize = 300;
    const RECHT: u32 = 0o644;

    fn mit_werkstatt<Q: Prozess>(self, prozess: Q, orte: Kiorte) -> KiHilfe<K, Q> {
        KiHilfe { ki: self.ki, schluessel: self.schluessel, sperre: self.sperre, jetzt: self.jetzt, prozess, orte }
    }

    fn schluessel(&self, kennung: Option<&str>) -> Option<String> {
        let eigen = kennung.and_then(|kennung| self.schluessel.parent().map(|ordner| ordner.join(Self::PROJEKTE).join(kennung).join(Self::SCHLUESSELDATEI)));
        eigen.into_iter().chain([self.schluessel.clone()]).find_map(|pfad| fs::read_to_string(pfad).ok()).map(|text| text.trim().to_owned())
    }

    fn fragen(&self, frage: &KiFrage, schluessel: &str, kasse: &mut KiKasse, reparatur: bool) -> KiAntwort {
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

    fn anfang(text: &str, zeichen: usize) -> String {
        text.chars().take(zeichen).collect()
    }

    fn anthropic_sperren(&self, meldung: &str) -> String {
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

    fn bis(wert: Option<&JsonWert>) -> f64 {
        match wert {
            Some(JsonWert::Komma(zahl)) => *zahl,
            Some(JsonWert::Ganz(ziffern) | JsonWert::Text(ziffern)) => ziffern.trim().parse().unwrap_or(0.0),
            Some(JsonWert::Wahrheit(true)) => 1.0,
            _ => 0.0,
        }
    }

    fn anthropic_gesperrt(&self) -> Option<String> {
        let sperre = JsonLeser::lesen(&fs::read(&self.sperre).ok()?).ok()?;
        let bis = Self::bis(sperre.feld("bis"));
        if bis <= (self.jetzt)() {
            return None;
        }
        Some(format!("Das Limit in der Claude Console ist erreicht. Die Werft versucht es jeden Tag einmal neu, nächster Versuch {}.", Uhr::text(bis)))
    }

    fn hindernis(&self, projekt: &Projekt, kasse: &KiKasse, liste: &Projektliste, console: &JsonWert) -> Option<String> {
        if !projekt.regeln_sichern() {
            return Some(format!(
                "Für {} gibt es kein Regelwerk (CLAUDE.md auf dem Tower). Ohne Regeln arbeitet die KI nicht. Lege es in der Karte Regeln an, danach geht es von selbst weiter.",
                projekt.titel()
            ));
        }
        self.anthropic_gesperrt().or_else(|| kasse.sperre(liste, console, true))
    }
}

#[cfg_attr(not(test), expect(dead_code))]
impl<K: Ki, P: Prozess + Clone> KiHilfe<K, P> {
    const SICHTEN: &'static str = concat!(
        "Du sortierst einen roten Bericht einer automatischen Prüfung. Benutze keine Werkzeuge. Antworte nur mit ",
        "einer Zeile JSON: {{\"art\": \"code\" oder \"umgebung\", \"schwer\": true oder false, \"grund\": \"ein kurzer ",
        "deutscher Satz\"}}. \"umgebung\" heißt: Im Projekt gibt es nichts zu reparieren, nur der Tower selbst hat ",
        "ein Problem (Werkzeug fehlt, Netz, Platte voll). Alles andere ist \"code\", auch Fehler in der ",
        "Teststeuerung des Projekts. \"schwer\" heißt: Miri meldet wirklich Undefined Behavior, ein Fehler in ",
        "unsafe-Code, Nebenläufigkeit oder eine völlig unklare Ursache. Ein Abbruch vor dem ersten Test (Aufbau, ",
        "fehlende Datei, Steuerung) ist nie schwer.\n\nBericht:\n{bericht}"
    );
    const REPARIEREN: &'static str = concat!(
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
    const VORHER: &'static str = concat!("\n\nEin Vorgänger hat es schon versucht und ist nicht fertig geworden. Seine Änderungen liegen ", "bereits im Ordner. Seine Antwort:\n\n{antwort}");
    const NACHARBEIT: &'static str = concat!(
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
    const PLANEN: &'static str = concat!(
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
    const BAUEN: &'static str = concat!(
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
    const NOCHMAL: &'static str = concat!("\n\nDieser Teil wurde schon {versuche}-mal versucht und ist nicht grün geworden. Letzter Stand ", "und Grund:\n\n{grund}\n\n{weiter}");
    const NEU_ANFANGEN: &'static str = "Fang neu an und mach es diesmal so, dass alles grün wird.";
    const WEITERMACHEN: &'static str = concat!(
        "Die Änderungen des letzten Versuchs sind in dieser Arbeitskopie schon eingespielt. Fang nicht neu ",
        "an: Prüf kurz den Stand (git diff, Tests) und mach dort weiter, bis alles grün ist. Arbeite in ",
        "kleinen Schritten und prüf zwischendurch, damit du nicht wieder an das Rundenlimit kommst."
    );
    const REGELN: &'static str = concat!(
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
    const BAURUNDEN: &'static str = "100";
    const LESEN: &'static str = "Read,Glob,Grep";
    const TEILE: usize = 8;
    const GROESSE: usize = 60_000;
    const PRUEFZEIT: Duration = Duration::from_secs(90 * 60);
    const RUNDEN_SICHTEN: &'static str = "2";
    const RUNDEN_REPARATUR: &'static str = "40";
    const RUNDEN_PLANEN: &'static str = "30";
    const RUNDEN_REGELN: &'static str = "30";
    const RUNDEN_CHRONIK: &'static str = "1";
    const GRUEN: &'static str = "ERGEBNIS: GRÜN";
    const TITEL: &'static str = "TITEL:";
    const PFEIL: &'static str = "→ ";
    const LOGENDE: &'static str = ".log";
    const LOGZEILEN: usize = 30;
    const TEIL: usize = 1500;
    const WEG: usize = 300;
    const PLANANTWORT: usize = 3000;
    const GRUND: usize = 3000;
    const BAUGRUND: usize = 1500;
    const NACHPRUEFUNG: usize = 4000;
    const VORHER_BERICHT: usize = 8000;
    const TITELLAENGE: usize = 80;
    const AENDERUNGEN: usize = 30;
    const MINDESTFASSUNG: usize = 50;
    const AUSGELASSEN: &'static [&'static str] = &["target", "node_modules"];

    fn frage(aufgabe: &str, runden: &str, auftrag: String, ordner: &Path) -> Result<KiFrage, String> {
        KiFrage::neu(aufgabe, runden, auftrag, ordner)
    }

    fn stellen(&self, frage: Result<KiFrage, String>, schluessel: &str, lage: &mut Kassenlage, reparatur: bool) -> KiAntwort {
        match frage {
            Ok(frage) => self.fragen(&frage, schluessel, &mut lage.kasse, reparatur),
            Err(grund) => KiAntwort::gescheitert(format!("Auftrag an die KI abgelehnt: {grund}")),
        }
    }

    fn stempel(&self) -> String {
        Uhr::stempel((self.jetzt)() as i64)
    }

    fn mitgeben(&self, kennung: &str) -> String {
        let anweisungen = Anweisungen::oeffnen(&self.orte.anweisungen).als_text();
        let mut text = if anweisungen.is_empty() { String::new() } else { format!("\n\n{anweisungen}") };
        text.push_str(&Momentaufnahme { ordner: self.orte.moment.clone() }.ueberblick(kennung));
        text.push_str(&Roadmap { ordner: self.orte.roadmap.clone() }.kurz(kennung));
        text
    }

    fn auftrag(&self, bericht: &str, vorher: &str, kennung: &str) -> String {
        Vorlage::fuellen(Self::REPARIEREN, &[("bericht", bericht), ("anweisungen", &self.mitgeben(kennung)), ("vorher", vorher)])
    }

    fn protokollpfade(&self, bericht: &str) -> Vec<String> {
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

    fn protokolle(&self, bericht: &str) -> String {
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

    fn urteil(antwort: &str) -> JsonWert {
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

    fn sichtung(antwort: &str, protokolle: &str, kosten: f64) -> Sichtung {
        let urteil = Self::urteil(antwort);
        let text = |name: &str, sonst: &str| urteil.feld(name).map_or_else(|| sonst.to_owned(), |wert| Strom::wort(Some(wert)));
        Sichtung {
            art: text("art", "code"),
            schwer: KiAntwort::wahr(urteil.feld("schwer")) || protokolle.contains("Undefined Behavior"),
            grund: text("grund", "Sichtung unklar, wird als Codefehler behandelt."),
            kosten,
        }
    }

    fn sichten(&self, bericht: &str, schluessel: &str, lage: &mut Kassenlage) -> Sichtung {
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

    fn ordner(pfad: &Path) -> Result<(), String> {
        fs::create_dir_all(pfad).map_err(|grund| format!("{} ließ sich nicht anlegen: {grund}", pfad.to_string_lossy()))
    }

    fn name(ziel: &Path) -> String {
        ziel.file_name().map(|name| name.to_string_lossy().into_owned()).unwrap_or_default()
    }

    fn verlauf(&self, projekt: &Projekt, art: &str) -> Result<PathBuf, String> {
        let ziel = self.orte.berichte.join(format!("{}-{}-{art}", projekt.kennung, self.stempel()));
        Self::ordner(&ziel)?;
        Ok(ziel.join("verlauf.jsonl"))
    }

    fn vorbereiten(&self, projekt: &Projekt, lage: &Kassenlage) -> Result<String, Kiergebnis> {
        let Some(schluessel) = self.schluessel(Some(&projekt.kennung)) else {
            Self::log("schluessel", &[("projekt", &projekt.kennung), ("ergebnis", "kein API-Schlüssel, KI-Hilfe übersprungen")]);
            return Err(Kiergebnis::OhneSchluessel);
        };
        match self.hindernis(projekt, &lage.kasse, &lage.liste, &lage.console) {
            Some(grund) => Err(Kiergebnis::Aufgeschoben { grund }),
            None => Ok(schluessel),
        }
    }

    fn protokolliert(was: &str, projekt: &Projekt, lauf: impl FnOnce() -> Result<Kiergebnis, String>) -> Result<Kiergebnis, String> {
        let beginn = Instant::now();
        let ergebnis = lauf();
        let bericht = match &ergebnis {
            Ok(ergebnis) => ergebnis.kurz(),
            Err(grund) => format!("Fehler: {grund}"),
        };
        Self::log(was, &[("projekt", &projekt.kennung), ("dauer", &format!("{:.1} s", beginn.elapsed().as_secs_f64())), ("ergebnis", &bericht)]);
        ergebnis
    }

    fn helfen(&self, projekt: &Projekt, bericht: &str, lage: &mut Kassenlage) -> Result<Kiergebnis, String> {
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

    fn plan(antwort: &str) -> (Vec<String>, Vec<String>) {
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

    fn planen(&self, projekt: &Projekt, auftrag: &str, lage: &mut Kassenlage) -> Result<Kiergebnis, String> {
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

    fn block<'a>(antwort: &'a str, name: &str) -> Option<&'a str> {
        let (auf, zu) = (format!("<{name}>"), format!("</{name}>"));
        let anfang = antwort.find(&auf)? + auf.len();
        let ende = antwort[anfang..].find(&zu)?;
        Some(&antwort[anfang..anfang + ende])
    }

    fn regelvorschlag(antwort: &str, kosten: f64) -> Kiergebnis {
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

    fn regeln(&self, projekt: &Projekt, hinweis: &str, lage: &mut Kassenlage) -> Result<Kiergebnis, String> {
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

    fn git(&self, ordner: &Path) -> Git<P> {
        Git::mit(ordner, None, Git::<P>::QUELLE, self.prozess.clone())
    }

    fn fortsetzen(&self, kopie: &Path, vorher: &str) -> bool {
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

    fn titel(antwort: &str, teil: &str) -> String {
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

    fn bauen(&self, projekt: &Projekt, bauteil: &Bauteil, lage: &mut Kassenlage) -> Result<Kiergebnis, String> {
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
            let frage = Self::frage("bauen", Self::BAURUNDEN, text, &kopie).map(|frage| frage.mit_werkzeugen(Self::WERKZEUGE, "").mit_verlauf(&verlauf));
            let antwort = self.stellen(frage, &schluessel, lage, true);
            let stufen = vec![format!("### Opus baut ({:.2} $)\n\n{}", antwort.kosten, antwort.text)];
            let titel = Self::titel(&antwort.text, &bauteil.teil);
            let arbeit = Kiarbeit { kopie, ziel, stempel, verlauf: Some(verlauf), stufen };
            let abschluss = self.abschliessen(projekt, arbeit, &format!("Teil des Auftrags:\n\n{}", bauteil.teil), &antwort.text, &titel, lage)?;
            let grund = if abschluss.nachpruefung.is_empty() { Vorlage::ende(&antwort.text, Self::BAUGRUND) } else { abschluss.nachpruefung.clone() };
            Ok(Kiergebnis::Fertig { abschluss, grund })
        })
    }

    fn abschreiben(quelle: &Path, ziel: &Path) -> io::Result<()> {
        fs::copy(quelle, ziel)?;
        let geaendert = fs::metadata(quelle)?.modified()?;
        fs::File::options().write(true).open(ziel)?.set_modified(geaendert)
    }

    fn nachpruefen(&self, projekt: &Projekt, kopie: &Path) -> (i32, String) {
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

    fn baum(quelle: &Path, ziel: &Path) -> io::Result<()> {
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

    fn kopieren(&self, projekt: &Projekt, stempel: &str, zweig: Option<&str>) -> Result<PathBuf, String> {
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

    fn chronik(&self, projekt: &Projekt, titel: &str, unterschied: &str, bericht: &str, lage: &mut Kassenlage) -> Vec<String> {
        let Some(schluessel) = self.schluessel(Some(&projekt.kennung)) else { return Vec::new() };
        if lage.sperre(false).is_some() {
            return Vec::new();
        }
        let frage = Self::frage("chronik", Self::RUNDEN_CHRONIK, Chronist::auftrag(titel, unterschied, bericht), &self.orte.heim).map(|frage| frage.mit_werkzeugen("", Chronist::OHNE_WERKZEUGE));
        Chronist::punkte(&self.stellen(frage, &schluessel, lage, false).text)
    }

    fn abschliessen(&self, projekt: &Projekt, arbeit: Kiarbeit, bericht: &str, antwort: &str, titel: &str, lage: &mut Kassenlage) -> Result<Abschluss, String> {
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

    fn nacharbeiten(&self, projekt: &Projekt, stand: &JsonWert, lage: &mut Kassenlage) -> Result<Kiergebnis, String> {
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

    fn schreiben(ziel: &Path, projekt: &Projekt, stempel: &str, bericht: &str, stufen: &[String]) -> Result<(), String> {
        let inhalt = format!("# {} {stempel}\n\n## Prüfung\n\n{bericht}\n\n## KI\n\n{}\n", projekt.titel(), stufen.join("\n\n"));
        fs::write(ziel.join("bericht.md"), inhalt).map_err(|grund| format!("bericht.md nicht geschrieben: {grund}"))
    }
}

#[cfg_attr(not(test), expect(dead_code))]
impl Kiergebnis {
    fn kurz(&self) -> String {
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

struct Standardpruefung<P: Prozess = Prozesse> {
    prozess: P,
    uhr: fn() -> f64,
    zeit: Duration,
}

impl<P: Prozess> Part for Standardpruefung<P> {
    type Level = Tier<3>;
    const NAME: &'static str = "Standardpruefung";
}

impl<P: Prozess> Domain for Standardpruefung<P> {}

impl Standardpruefung {
    fn neu() -> Self {
        Self::mit(Prozesse, Uhr::jetzt)
    }
}

impl<P: Prozess> Standardpruefung<P> {
    const ZEIT: Duration = Duration::from_secs(3_600);
    const ZEITLIMIT: &'static str = "Zeitlimit von einer Stunde überschritten.";
    const FREMD: &'static [&'static str] = &["node_modules", "target", ".git", ".venv", "__pycache__"];
    const PYTHON: &'static str = "python3";
    const CACHE: &'static str = "PYTHONPYCACHEPREFIX";
    const ZEILEN: usize = 40;
    const FAELLIG: &'static str = "jeder Lauf";
    const ORDNUNG: &'static str = "tests/ordnung.test.mjs";

    fn mit(prozess: P, uhr: fn() -> f64) -> Self {
        Self { prozess, uhr, zeit: Self::ZEIT }
    }

    fn befehl(teile: &[&str]) -> Vec<OsString> {
        teile.iter().map(OsString::from).collect()
    }

    fn sprache(kennung: &str, ordner: &Path) -> Vec<(&'static str, Vec<Vec<OsString>>)> {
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

    fn python_tests(ordner: &Path) -> bool {
        fs::read_dir(ordner.join("tests")).is_ok_and(|eintraege| {
            eintraege.flatten().any(|eintrag| {
                let name = eintrag.file_name();
                let name = name.as_bytes();
                name.len() >= 8 && name.starts_with(b"test_") && name.ends_with(b".py")
            })
        })
    }

    fn skripte(ordner: &Path) -> Vec<PathBuf> {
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

    fn schritte(ordner: &Path) -> Vec<(&'static str, Vec<Vec<OsString>>)> {
        let mut liste: Vec<(&'static str, Vec<Vec<OsString>>)> = Sprache::alle(ordner).iter().flat_map(|sprache| Self::sprache(sprache.kennung, ordner)).collect();
        liste.push(("javascript", Self::skripte(ordner).into_iter().map(|datei| vec![OsString::from("node"), OsString::from("--check"), datei.into_os_string()]).collect()));
        liste.push(("ordnung", if ordner.join(Self::ORDNUNG).is_file() { vec![Self::befehl(&["node", Self::ORDNUNG])] } else { Vec::new() }));
        liste.retain(|(_, befehle)| !befehle.is_empty());
        liste
    }

    fn schritt(&self, befehle: &[Vec<OsString>], ordner: &Path, umgebung: &[(OsString, OsString)]) -> (i32, String) {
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

    fn ende(text: &str) -> String {
        let zeilen = Tagebuch::zeilen(text.trim_matches(Projektliste::leer));
        zeilen.get(zeilen.len().saturating_sub(Self::ZEILEN)..).unwrap_or_default().join("\n")
    }

    fn eintrag(&self, gruen: bool, alt: Option<&JsonWert>) -> JsonWert {
        let erfolg = if gruen { JsonWert::Text(Uhr::minute((self.uhr)())) } else { alt.and_then(|alt| alt.feld("success_iso")).cloned().unwrap_or(JsonWert::Nichts) };
        JsonWert::Tafel(vec![
            ("result".to_string(), JsonWert::Text(if gruen { "ok" } else { "fail" }.to_string())),
            ("success_iso".to_string(), erfolg),
            ("next_due".to_string(), JsonWert::Text(Self::FAELLIG.to_string())),
        ])
    }

    fn ausfuehren(&self, ordner: &Path, aus: &mut dyn io::Write) -> io::Result<i32> {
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

struct Schluesselbrief {
    art: Option<String>,
    projekt: String,
    wert: Option<String>,
    bekannt: bool,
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
    const ARTEN: [(&'static str, &'static str); 4] =
        [("github-token", "GitHub-Token"), ("crates-token", "crates.io-Token"), ("anthropic-key", "API-Schlüssel (KI)"), ("admin-key", "Admin-Schlüssel (Console)")];
    const PROJEKTARTEN: &'static [&'static str] = &["github-token", "crates-token", "anthropic-key"];
    const ALLGEMEIN: &'static [&'static str] = &["anthropic-key", "admin-key", "github-token", "crates-token"];
    const KUERZESTE: usize = 20;
    const LAENGSTE: usize = 300;
    const PROBE: &'static str = "xxxxxxxxxxxxxxxxxxxx";

    fn aus(paare: &[(String, JsonWert)], liste: &Projektliste) -> Self {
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

    fn art_in(&self, arten: &[&str]) -> bool {
        self.art.as_deref().is_some_and(|art| arten.contains(&art))
    }

    fn form(wert: &str) -> bool {
        let kern = wert.strip_suffix('\n').unwrap_or(wert);
        (Self::KUERZESTE..=Self::LAENGSTE).contains(&kern.len()) && kern.bytes().all(|zeichen| zeichen.is_ascii_alphanumeric() || b"_.:-".contains(&zeichen))
    }
}

struct Tresor<A: Anfrage = Https, B: Besitzer = Chown> {
    wurzel: PathBuf,
    anfrage: A,
    besitzer: B,
    uhr: fn() -> f64,
}

impl<A: Anfrage, B: Besitzer> Part for Tresor<A, B> {
    type Level = Tier<3>;
    const NAME: &'static str = "Tresor";
}

impl<A: Anfrage, B: Besitzer> Domain for Tresor<A, B> {}

impl Tresor {
    fn neu() -> Self {
        Self::mit(PathBuf::from("/"), Https, Chown, Uhr::jetzt)
    }
}

impl<A: Anfrage, B: Besitzer> Tresor<A, B> {
    const ANTHROPIC: &'static str = "https://api.anthropic.com/v1";
    const ANTHROPIC_VERSION: &'static str = "2023-06-01";
    const ZEIT: Duration = Duration::from_secs(20);
    const FEHLERCODE: u16 = 400;
    const ORDNERRECHT: u32 = 0o700;
    const DATEIRECHT: u32 = 0o600;
    const STANDRECHT: u32 = 0o644;
    const HINWEIS_ANFANG: usize = 20;
    const HINWEIS_ENDE: usize = 6;

    fn mit(wurzel: PathBuf, anfrage: A, besitzer: B, uhr: fn() -> f64) -> Self {
        Self { wurzel, anfrage, besitzer, uhr }
    }

    fn ort(&self, fest: &str) -> PathBuf {
        self.wurzel.join(fest.trim_start_matches('/'))
    }

    fn liste(&self) -> Projektliste {
        Projektliste::oeffnen(&self.ort(Ort::PROJEKTLISTE))
    }

    fn platz(projekt: &str, art: &str) -> String {
        format!("{}:{art}", if projekt.is_empty() { "_" } else { projekt })
    }

    fn gleich(hinweis: &str, console: &str) -> bool {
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

    fn teilen(text: &str) -> Vec<&str> {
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

    fn stand(&self) -> JsonWert {
        JsonWert::Tafel(JsonLeser::datei_tafel::<Self>(&self.ort(Ort::TRESORSTAND)).unwrap_or_default())
    }

    fn schreiben(&self, stand: &JsonWert) -> io::Result<()> {
        JsonSchreiber::DATEI.ablegen_mit(&self.ort(Ort::TRESORSTAND), stand, Some(Self::STANDRECHT))
    }

    fn ziele(&self, projekt: &str, art: &str) -> Vec<(PathBuf, &'static str)> {
        let tresor = self.ort(Ort::TRESOR);
        let unter = |basis: PathBuf| if projekt.is_empty() { basis.join(art) } else { basis.join(projekt).join(art) };
        match art {
            "github-token" | "crates-token" => vec![(unter(tresor), "freigabe")],
            "admin-key" => vec![(tresor.join(art), "freigabe")],
            _ if !projekt.is_empty() => vec![(self.ort(Ort::PRUEF).join(".config/pruef/projekte").join(projekt).join(art), "pruef")],
            _ => vec![(self.ort(Ort::PRUEF).join(".config/pruef").join(art), "pruef"), (self.ort(Ort::SEITENHEIM).join(".config/pruef").join(art), "seite")],
        }
    }

    fn ablegen(&self, pfad: &Path, benutzer: &str, wert: &str) -> io::Result<()> {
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

    fn anfrage(&self, adresse: &str, kopf: &[(&str, &str)]) -> (u16, JsonWert) {
        let gesuch = kopf.iter().fold(Gesuch::neu("GET", adresse, Self::ZEIT), |gesuch, (name, wert)| gesuch.mit_kopf(name, wert));
        match gesuch.schicken(&self.anfrage) {
            Err(fehler) => (0, JsonWert::Tafel(vec![("fehler".into(), JsonWert::Text(fehler.to_string()))])),
            Ok(antwort) if antwort.code >= Self::FEHLERCODE => (antwort.code, JsonWert::Tafel(Vec::new())),
            Ok(antwort) if antwort.inhalt.is_empty() => (antwort.code, JsonWert::Tafel(Vec::new())),
            Ok(antwort) => (antwort.code, JsonLeser::lesen(&antwort.inhalt).unwrap_or(JsonWert::Tafel(Vec::new()))),
        }
    }

    fn schreibt(&self, wert: &str, repo: &str) -> bool {
        let anmeldung = Secret::base64(format!("x-access-token:{wert}").as_bytes());
        Log::verbergen(&anmeldung);
        let adresse = format!("https://github.com/{repo}.git/info/refs?service=git-receive-pack");
        self.anfrage(&adresse, &[("Authorization", &format!("Basic {anmeldung}")), ("User-Agent", "git/werft-tresor")]).0 == 200
    }

    fn konto(&self, wert: &str) -> String {
        let adresse = format!("{}/user", GitHub::<A>::API);
        let (code, daten) = self.anfrage(&adresse, &[("Authorization", &format!("Bearer {wert}")), ("User-Agent", "tower-tresor"), ("Accept", "application/vnd.github+json")]);
        if code != 200 {
            return String::new();
        }
        daten.feld("login").filter(|login| KiKasse::wahr(login)).map(|login| Projektliste::wort(Some(login))).unwrap_or_default()
    }

    fn pruefen(&self, projekt: &str, art: &str, wert: &str) -> (Option<bool>, String, String) {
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
                if self.konto(wert).is_empty() {
                    return fertig(false, "GitHub lehnt den Token ab");
                }
                if !matches!(eintrag, Some(JsonWert::Text(_))) || !self.schreibt(wert, &ziel) {
                    return fertig(false, &format!("angemeldet, darf aber nicht in {ziel} schreiben: im Token das Repo freigeben und Contents auf Read and write stellen"));
                }
                fertig(true, "funktioniert, darf schreiben")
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

    fn anthropic(&self, pfad: &str, wert: &str) -> u16 {
        self.anfrage(&format!("{}/{pfad}", Self::ANTHROPIC), &[("x-api-key", wert), ("anthropic-version", Self::ANTHROPIC_VERSION)]).0
    }

    fn hinweis(art: &str, wert: &str) -> String {
        if art != "anthropic-key" {
            return String::new();
        }
        let anfang: String = wert.chars().take(Self::HINWEIS_ANFANG).collect();
        let zahl = wert.chars().count();
        let ende: String = wert.chars().skip(zahl.saturating_sub(Self::HINWEIS_ENDE)).collect();
        format!("{anfang}|{ende}")
    }

    fn vermerk(&self, gut: Option<bool>, text: &str, hinweis: String) -> Vec<(String, JsonWert)> {
        vec![
            ("zeit".into(), JsonWert::Komma((self.uhr)())),
            ("ok".into(), gut.map_or(JsonWert::Nichts, JsonWert::Wahrheit)),
            ("pruefung".into(), JsonWert::Text(text.into())),
            ("hinweis".into(), JsonWert::Text(hinweis)),
        ]
    }

    fn vermerken(&self, projekt: &str, art: &str, wert: &str) -> io::Result<String> {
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

    fn bestaetigen(&self, projekt: &str, art: &str, text: &str) -> io::Result<()> {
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

    fn entfernen(&self, kennung: &str, liste: &Projektliste) -> io::Result<String> {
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

    fn einlagern(&self) -> i32 {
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

    fn bearbeiten(&self, brief: &Brief, liste: &Projektliste) -> io::Result<String> {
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

    fn gespeichert(&self, projekt: &str, art: &str) -> io::Result<Option<String>> {
        let Some((ziel, _)) = self.ziele(projekt, art).into_iter().next() else { return Ok(None) };
        if !ziel.is_file() {
            return Ok(None);
        }
        let text = fs::read_to_string(&ziel)?;
        let wert = text.trim_matches(Projektliste::leer).to_string();
        Log::verbergen(&wert);
        Ok(Some(wert))
    }

    fn nachpruefen(&self, projekt: &str, art: &str) -> io::Result<String> {
        if let Some(wert) = self.gespeichert(projekt, art)? {
            return self.vermerken(projekt, art, &wert);
        }
        let platz = Self::platz(projekt, art);
        let mut stand = self.stand();
        stand.setzen(&platz, JsonWert::Tafel(self.vermerk(Some(false), "kein Schlüssel gespeichert", String::new())));
        self.schreiben(&stand)?;
        Ok(format!("{platz}: kein Schlüssel gespeichert"))
    }

    fn bestand(&self) -> i32 {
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

type Posten = (JsonWert, f64, i64);

struct Console<A: Anfrage = Https> {
    schluessel: String,
    wurzel: PathBuf,
    anfrage: A,
    uhr: fn() -> f64,
}

impl<A: Anfrage> Part for Console<A> {
    type Level = Tier<3>;
    const NAME: &'static str = "Console";
}

impl<A: Anfrage> Domain for Console<A> {}

impl Console {
    fn neu(schluessel: &str) -> Self {
        Self::mit(schluessel, PathBuf::from("/"), Https, Uhr::jetzt)
    }
}

impl<A: Anfrage> Console<A> {
    const API: &'static str = "https://api.anthropic.com/v1/organizations";
    const BETA: &'static str = "analytics-usage-cost-2026-08-24";
    const VERSION: &'static str = "2023-06-01";
    const ZEIT: Duration = Duration::from_secs(30);
    const AUSZUG: usize = 200;
    const FEHLERTEXT: usize = 300;
    const KOSTENSEITE: &'static str = "1000";
    const LISTENSEITE: &'static str = "100";
    const STUNDE: i64 = 3_600;
    const CENT: f64 = 100.0;
    const RECHT: u32 = 0o644;
    const OHNE: &'static str = "ohne";
    const GESAMT: &'static str = "gesamt";
    const STANDARD: &'static str = "Default";

    fn mit(schluessel: &str, wurzel: PathBuf, anfrage: A, uhr: fn() -> f64) -> Self {
        if !schluessel.is_empty() {
            Log::verbergen(schluessel);
        }
        Self { schluessel: schluessel.to_string(), wurzel, anfrage, uhr }
    }

    fn ort(&self, fest: &str) -> PathBuf {
        self.wurzel.join(fest.trim_start_matches('/'))
    }

    fn kodieren(parameter: &[(&str, String)]) -> String {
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

    fn text(wert: &JsonWert) -> String {
        match wert {
            JsonWert::Text(text) => text.clone(),
            anders => JsonSchreiber::ZEILE.text(anders),
        }
    }

    fn selbe(links: &JsonWert, rechts: &JsonWert) -> bool {
        JsonSchreiber::ZEILE.text(links) == JsonSchreiber::ZEILE.text(rechts)
    }

    fn holen(&self, pfad: &str, parameter: &[(&str, String)]) -> Result<JsonWert, String> {
        let gesuch = Gesuch::neu("GET", format!("{}{pfad}?{}", Self::API, Self::kodieren(parameter)), Self::ZEIT)
            .mit_kopf("x-api-key", &self.schluessel)
            .mit_kopf("anthropic-version", Self::VERSION)
            .mit_kopf("anthropic-beta", Self::BETA);
        let antwort = gesuch.schicken(&self.anfrage).map_err(|fehler| fehler.to_string())?;
        Self::antwort(&antwort)
    }

    fn antwort(antwort: &Antwort) -> Result<JsonWert, String> {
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

    fn liste<'a>(daten: &'a JsonWert, feld: &str) -> Result<&'a [JsonWert], String> {
        match daten.feld(feld) {
            None => Ok(&[]),
            Some(JsonWert::Liste(werte)) => Ok(werte),
            Some(_) => Err(format!("Console-Antwort: {feld} ist keine Liste")),
        }
    }

    fn tafel<'a>(wert: Option<&'a JsonWert>, was: &str) -> Result<Option<&'a JsonWert>, String> {
        match wert {
            Some(tafel @ JsonWert::Tafel(_)) => Ok(Some(tafel)),
            Some(anders) if KiKasse::wahr(anders) => Err(format!("Console-Antwort: {was} ist keine Tafel")),
            _ => Ok(None),
        }
    }

    fn betrag(wert: Option<&JsonWert>) -> Result<f64, String> {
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

    fn anzahl(wert: Option<&JsonWert>) -> Result<i64, String> {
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

    fn buchen(summen: &mut Vec<Posten>, kennung: JsonWert, kosten: f64, anfragen: i64) {
        match summen.iter_mut().find(|(vorhanden, _, _)| Self::selbe(vorhanden, &kennung)) {
            Some(posten) => {
                posten.1 += kosten;
                posten.2 = posten.2.saturating_add(anfragen);
            }
            None => summen.push((kennung, kosten, anfragen)),
        }
    }

    fn seite(daten: &JsonWert, gruppe: Option<&str>, summen: &mut Vec<Posten>) -> Result<(), String> {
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

    fn kosten(&self, anfang: i64, ende: i64, gruppe: Option<&str>) -> Result<(Vec<Posten>, JsonWert), String> {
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

    fn summe(summen: &[Posten]) -> (f64, i64) {
        (Projektliste::runden(KiKasse::summe(summen.iter().map(|posten| posten.1))), summen.iter().fold(0_i64, |summe, posten| summe.saturating_add(posten.2)))
    }

    fn posten<'a>(summen: &'a [Posten], kennung: &JsonWert) -> Option<&'a Posten> {
        summen.iter().find(|(vorhanden, _, _)| Self::selbe(vorhanden, kennung))
    }

    fn schluessel_liste(&self) -> Result<Vec<JsonWert>, String> {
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

    fn hinweis(&self) -> String {
        let tresor = Tresor::mit(self.wurzel.clone(), Https, Chown, self.uhr);
        match tresor.stand().feld(&Tresor::<Https, Chown>::platz("", "anthropic-key")).and_then(|eintrag| eintrag.feld("hinweis")) {
            Some(JsonWert::Text(hinweis)) => hinweis.clone(),
            _ => String::new(),
        }
    }

    fn bereiche(&self, anfang: i64, tag: i64, jetzt: i64, schluessel: &[JsonWert]) -> Result<Vec<JsonWert>, String> {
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

    fn eintrag(id: JsonWert, name: JsonWert, hinweis: JsonWert, status: JsonWert, kosten: f64, anfragen: i64) -> JsonWert {
        JsonWert::Tafel(vec![
            ("id".into(), id),
            ("name".into(), name),
            ("hinweis".into(), hinweis),
            ("status".into(), status),
            ("kosten".into(), JsonWert::Komma(Projektliste::runden(kosten))),
            ("anfragen".into(), JsonWert::Ganz(anfragen.to_string())),
        ])
    }

    fn bericht(&self, jetzt: f64) -> Result<JsonWert, String> {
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

    fn abfragen(&self) -> Result<i32, String> {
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

struct Startpaket {
    quelle: PathBuf,
    heim: PathBuf,
    root: fn() -> bool,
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
    const TEXT: &'static [&'static str] = &["md", "sh", "js", "mjs", "css", "html", "py", "rs", "toml", "json", "webmanifest", "svg", "txt", "yml", "yaml"];
    const WEG: &'static [&'static str] = &["target", "node_modules", ".venv", "__pycache__", ".DS_Store", ".git", "*.db", "*.sqlite*"];
    const RIEGEL: &'static str = "/.claude/hooks/";
    const HERKUNFT: &'static str = "liegt zentral unter `";
    const SKRIPT: &'static str = "sh";
    const SPRACHE_MAC: &'static str = "en_US.UTF-8";
    const SPRACHE_TOWER: &'static str = "C.UTF-8";
    const ORDNERRECHT: u32 = 0o755;
    const SKRIPTRECHT: u32 = 0o755;
    const DATEIRECHT: u32 = 0o644;
    const HAKENZEIT: &'static str = "10";
    const STATUS: &'static str = "/proc/self/status";
    const TOWER: &'static str = concat!(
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

    fn neu(quelle: PathBuf) -> Self {
        Self::mit(quelle, PathBuf::from(Ort::PRUEF), Self::als_root)
    }

    fn mit(quelle: PathBuf, heim: PathBuf, root: fn() -> bool) -> Self {
        Self { quelle, heim, root }
    }

    fn als_root() -> bool {
        fs::read_to_string(Self::STATUS).ok().and_then(|text| Self::effektiv(&text)) == Some(0)
    }

    fn effektiv(status: &str) -> Option<u32> {
        let zeile = status.lines().find_map(|zeile| zeile.strip_prefix("Uid:"))?;
        zeile.split_whitespace().nth(1)?.parse().ok()
    }

    fn ziel(&self) -> PathBuf {
        self.heim.join("claude")
    }

    fn konfig(&self) -> PathBuf {
        self.heim.join(".claude")
    }

    fn herkunft(text: &str) -> String {
        let mut rest = text;
        while let Some(stelle) = rest.find(Self::HERKUNFT) {
            rest = &rest[stelle + Self::HERKUNFT.len()..];
            if let Some(ende) = rest.find('`').filter(|ende| *ende > 0) {
                return rest[..ende].trim_end_matches('/').to_string();
            }
        }
        String::new()
    }

    fn weg(name: &OsStr) -> bool {
        let name = name.to_string_lossy();
        Self::WEG.iter().any(|muster| Projekt::passt(&name, muster))
    }

    fn anpassen(&self, datei: &Path, roh: &[u8], herkunft: &str) -> Option<String> {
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

    fn zeiten(quelle: &fs::Metadata, ziel: &Path) -> io::Result<()> {
        let zeiten = fs::FileTimes::new().set_accessed(quelle.accessed()?).set_modified(quelle.modified()?);
        fs::File::open(ziel)?.set_times(zeiten)
    }

    fn kopieren(&self, von: &Path, nach: &Path, herkunft: &str) -> io::Result<usize> {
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

    fn riegel(ziel: &Path) -> JsonWert {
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

    fn schreiben(ziel: &Path, inhalt: &str) -> io::Result<()> {
        let mut name = ziel.file_name().map(OsStr::to_os_string).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "Ziel ohne Dateinamen"))?;
        name.push(".neu");
        let zwischen = ziel.with_file_name(name);
        fs::write(&zwischen, inhalt)?;
        fs::set_permissions(&zwischen, fs::Permissions::from_mode(Self::DATEIRECHT))?;
        fs::rename(&zwischen, ziel)
    }

    fn austauschen(&self, herkunft: &str) -> io::Result<usize> {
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

    fn einrichten(&self, aus: &mut dyn io::Write) -> Result<i32, String> {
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

    fn ausfuehren(&self) -> io::Result<usize> {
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

struct Tower<P: Prozess = Prozesse> {
    wurzel: PathBuf,
    dienste: Vec<(String, String)>,
    prozess: P,
}

impl<P: Prozess> Part for Tower<P> {
    type Level = Tier<3>;
    const NAME: &'static str = "Tower";
}

impl<P: Prozess> Domain for Tower<P> {}

#[cfg_attr(not(test), expect(dead_code))]
impl Tower {
    fn neu() -> Self {
        Self::mit(PathBuf::from("/"), &Einstellungen::laden(), Prozesse)
    }
}

#[cfg_attr(not(test), expect(dead_code))]
impl<P: Prozess> Tower<P> {
    const DIENSTE: &'static [(&'static str, &'static str)] = &[
        ("pruef-lauf.timer", "Prüfstrecke"),
        ("pruef-nacharbeit.path", "Nacharbeit"),
        ("freigabe.path", "Briefträger"),
        ("tresor.path", "Tresor"),
        ("console.timer", "Console-Abfrage"),
        ("pruef-seite.service", "Diese Seite"),
        ("werft-update.path", "Selbst-Update"),
        ("werft-vorschau-bau.path", "Vorschau"),
    ];
    const FUEHLER: &'static [&'static str] = &["k10temp", "coretemp", "zenpower"];
    const TAETIGKEITEN: &'static [(&'static str, &'static str)] = &[
        ("strecke.py lauf", "Prüflauf aller Projekte"),
        ("strecke.py nacharbeit", "Nacharbeit nach einer Ablehnung"),
        ("claude -p", "KI {modell} arbeitet{ort}"),
        ("pruefung.py", "Teststeuerung läuft{ort}"),
        ("miri", "Miri prüft{ort}"),
        ("fuzz", "Fuzzing läuft{ort}"),
        ("cargo test", "Tests laufen{ort}"),
        ("clippy", "Clippy läuft{ort}"),
    ];
    const MODELL: &'static str = "--model ";
    const UNBEKANNT: &'static str = "unbekannt";
    const BENUTZER: &'static str = "pruef";
    const TIMER: &'static str = "pruef-lauf.timer";
    const ZEIT: Duration = Duration::from_secs(5);
    const KIB: u64 = 1_024;
    const TAUSEND: f64 = 1_000.0;

    fn mit(wurzel: PathBuf, einstellungen: &Einstellungen, prozess: P) -> Self {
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

    fn ort(&self, fest: &str) -> PathBuf {
        self.wurzel.join(fest.trim_start_matches('/'))
    }

    fn lesen(&self, fest: &str) -> Result<String, String> {
        let pfad = self.ort(fest);
        fs::read(&pfad).map(|roh| String::from_utf8_lossy(&roh).into_owned()).map_err(|fehler| format!("{} nicht lesbar: {fehler}", pfad.display()))
    }

    fn speicher(text: &str) -> Result<Vec<(String, u64)>, String> {
        text.lines()
            .map(|zeile| {
                let (schluessel, rest) = zeile.split_once(':').unwrap_or((zeile, ""));
                let zahl: i64 = rest.split_whitespace().next().ok_or_else(|| format!("meminfo: Zeile ohne Wert: {zeile}"))?.parse().map_err(|_| format!("meminfo: kein Wert in {zeile}"))?;
                let bytes = u64::try_from(zahl).ok().and_then(|zahl| zahl.checked_mul(Self::KIB)).ok_or_else(|| format!("meminfo: Wert außerhalb des Bereichs in {zeile}"))?;
                Ok((schluessel.to_string(), bytes))
            })
            .collect()
    }

    fn erstes(text: &str, datei: &str) -> Result<String, String> {
        text.split_whitespace().next().map(str::to_string).ok_or_else(|| format!("{datei} ist leer"))
    }

    fn kerne(text: &str) -> Option<u64> {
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

    fn platten(text: &str) -> Result<[(u64, u64); 2], String> {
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

    fn zahlen(&self) -> Result<JsonWert, String> {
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

    fn temperatur(&self) -> Option<f64> {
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

    fn dienste(&self) -> JsonWert {
        let befehl = Befehl::neu(["systemctl", "is-active"].into_iter().map(str::to_string).chain(self.dienste.iter().map(|(einheit, _)| einheit.clone()))).mit_zeit(Self::ZEIT);
        let antwort = befehl.roh(&self.prozess).map(|ausgabe| ausgabe.aus).unwrap_or_default();
        let mut zustaende = antwort.split_whitespace().map(str::to_string);
        JsonWert::Liste(
            self.dienste.iter().map(|(_, titel)| JsonWert::Liste(vec![JsonWert::Text(titel.clone()), JsonWert::Text(zustaende.next().unwrap_or_else(|| Self::UNBEKANNT.to_string()))])).collect(),
        )
    }

    fn wort(text: &str, vor: &str, zeichen: fn(char) -> bool) -> Option<String> {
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

    fn gross(wort: &str) -> String {
        let mut zeichen = wort.chars();
        zeichen.next().map_or_else(String::new, |erstes| erstes.to_uppercase().chain(zeichen.flat_map(char::to_lowercase)).collect())
    }

    fn taetigkeiten(text: &str) -> Vec<(String, u64)> {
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

    fn arbeit(&self) -> JsonWert {
        let befehl = Befehl::neu(["ps", "-u", Self::BENUTZER, "-o", "etimes=,args="]).mit_zeit(Self::ZEIT);
        let Ok(ausgabe) = befehl.roh(&self.prozess) else { return JsonWert::Liste(Vec::new()) };
        JsonWert::Liste(
            Self::taetigkeiten(&ausgabe.aus)
                .into_iter()
                .map(|(was, sekunden)| JsonWert::Tafel(vec![("was".into(), JsonWert::Text(was)), ("sekunden".into(), JsonWert::Ganz(sekunden.to_string()))]))
                .collect(),
        )
    }

    fn zeitpunkt(text: &str) -> Option<f64> {
        let wert = text.trim().trim_start_matches('@');
        let ziffern = wert.replace('.', "");
        if ziffern.is_empty() || !ziffern.bytes().all(|zeichen| zeichen.is_ascii_digit()) {
            return None;
        }
        wert.parse().ok()
    }

    fn naechster_lauf(&self) -> Option<f64> {
        let befehl = Befehl::neu(["systemctl", "show", Self::TIMER, "-p", "NextElapseUSecRealtime", "--value", "--timestamp=unix"]).mit_zeit(Self::ZEIT);
        befehl.roh(&self.prozess).ok().and_then(|ausgabe| Self::zeitpunkt(&ausgabe.aus))
    }
}

struct Vorschaubrief {
    root: bool,
    bekannt: bool,
    repo: bool,
    selbst: bool,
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
    fn aus(projekt: &Projekt, root: bool) -> Self {
        Self { root, bekannt: projekt.bekannt, repo: projekt.repo().is_some(), selbst: projekt.selbst() }
    }
}

struct Vorschau<P: Prozess = Prozesse, A: Anfrage = Https> {
    wurzel: PathBuf,
    aufruf: String,
    gesperrt: Vec<String>,
    tagebuch: Option<Tagebuch>,
    prozess: P,
    anfrage: A,
    uhr: fn() -> f64,
    root: fn() -> bool,
    warten: Duration,
    nochmal: Duration,
    takt: Duration,
}

impl<P: Prozess, A: Anfrage> Part for Vorschau<P, A> {
    type Level = Tier<3>;
    const NAME: &'static str = "Vorschau";
}

impl<P: Prozess, A: Anfrage> Domain for Vorschau<P, A> {}

impl Vorschau {
    fn neu() -> Self {
        let programm = env::current_exe().unwrap_or_else(|_| Path::new(Ort::PROGRAMM).join("werft"));
        let tagebuch = Ort::umgebung().ok().map(|ort| Tagebuch::fuer(&ort));
        Self::mit(PathBuf::from("/"), &Einstellungen::laden(), programm.to_string_lossy().into_owned(), tagebuch, Prozesse, Https)
    }
}

impl<P: Prozess, A: Anfrage> Vorschau<P, A> {
    const PORTE: std::ops::RangeInclusive<u16> = 9001..=9020;
    const BENUTZER: &'static str = "vorschau";
    const CODE: &'static str = "/srv/vorschau/projekte";
    const DATEN: &'static str = "/srv/vorschau/daten";
    const EINHEIT: &'static str = "/etc/systemd/system/werft-vorschau@.service";
    const WARTEN: Duration = Duration::from_secs(90);
    const TAKT: Duration = Duration::from_secs(1);
    const VERSUCH: Duration = Duration::from_secs(5);
    const NOCHMAL: Duration = Duration::from_secs(3);
    const BAUZEIT: Duration = Duration::from_secs(1800);
    const KLONZEIT: Duration = Duration::from_secs(600);
    const KURZ: Duration = Duration::from_secs(60);
    const DIENSTZEIT: Duration = Duration::from_secs(120);
    const MELDUNG: usize = 800;
    const VERMERK: usize = 600;
    const STANDRECHT: u32 = 0o644;
    const ORDNERRECHT: u32 = 0o755;
    const UMGEBUNG: &'static [(&'static str, &'static str)] =
        &[("HOME", "/srv/vorschau"), ("LANG", "C.UTF-8"), ("TMPDIR", "/tmp"), ("PATH", "/srv/vorschau/.cargo/bin:/srv/vorschau/.local/bin:/usr/local/bin:/usr/bin:/bin")];
    const SCHUTZ_VORN: &'static [&'static str] = &[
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
    const SCHUTZ_HINTEN: &'static [&'static str] = &["MemoryMax=8G", "TasksMax=1024", "CPUQuota=800%"];
    const UNZUGAENGLICH: &'static [&'static str] = &[Ort::PRUEF, Ort::FREIGABEHEIM, Ort::SEITENHEIM, Ort::AUFTRAG];
    const STATISCH: &'static str = "python3";

    fn mit(wurzel: PathBuf, einstellungen: &Einstellungen, aufruf: String, tagebuch: Option<Tagebuch>, prozess: P, anfrage: A) -> Self {
        let gesperrt = match einstellungen.wert("gesperrt") {
            Some(JsonWert::Liste(pfade)) => pfade.iter().map(|pfad| Projektliste::wort(Some(pfad))).collect(),
            _ => Vec::new(),
        };
        Self { wurzel, aufruf, gesperrt, tagebuch, prozess, anfrage, uhr: Uhr::jetzt, root: Startpaket::als_root, warten: Self::WARTEN, nochmal: Self::NOCHMAL, takt: Self::TAKT }
    }

    fn ort(&self, fest: &str) -> PathBuf {
        self.wurzel.join(fest.trim_start_matches('/'))
    }

    fn dienstname(kennung: &str) -> String {
        format!("werft-vorschau@{kennung}.service")
    }

    fn dauer(beginn: Instant) -> String {
        format!("{:.1} s", beginn.elapsed().as_secs_f64())
    }

    fn schutz(&self) -> Vec<String> {
        let mut schutz: Vec<String> = Self::SCHUTZ_VORN.iter().map(|zeile| (*zeile).to_string()).collect();
        schutz.push(format!("ReadWritePaths={}", Ort::VORSCHAU));
        let gesperrt: Vec<String> = self.gesperrt.iter().map(|pfad| format!("-{pfad}")).collect();
        schutz.push(format!("InaccessiblePaths={} {}", Self::UNZUGAENGLICH.join(" "), gesperrt.join(" ")));
        schutz.push(format!("ReadOnlyPaths={}", Path::new(Ort::VORSCHAUSTAND).parent().unwrap_or(Path::new(Ort::VORSCHAU)).display()));
        schutz.extend(Self::SCHUTZ_HINTEN.iter().map(|zeile| (*zeile).to_string()));
        schutz
    }

    fn einheit(&self) -> String {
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

    fn stand(&self) -> Vec<(String, JsonWert)> {
        JsonLeser::datei_tafel::<Self>(&self.ort(Ort::VORSCHAUSTAND)).unwrap_or_default()
    }

    fn eintrag(&self, kennung: &str) -> Option<JsonWert> {
        self.stand().into_iter().find(|(name, _)| name == kennung).map(|(_, eintrag)| eintrag).filter(|eintrag| matches!(eintrag, JsonWert::Tafel(_)))
    }

    fn ablegen(&self, stand: Vec<(String, JsonWert)>) -> io::Result<()> {
        let datei = self.ort(Ort::VORSCHAUSTAND);
        if let Some(eltern) = datei.parent() {
            match std::os::unix::fs::DirBuilderExt::mode(&mut fs::DirBuilder::new(), Self::ORDNERRECHT).create(eltern) {
                Err(fehler) if fehler.kind() != io::ErrorKind::AlreadyExists => return Err(fehler),
                _ => {}
            }
        }
        JsonSchreiber::DATEI.ablegen_mit(&datei, &JsonWert::Tafel(stand), Some(Self::STANDRECHT))
    }

    fn merken(&self, kennung: &str, felder: Vec<(&str, JsonWert)>) -> io::Result<()> {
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

    fn vergessen(&self, kennung: &str) -> io::Result<()> {
        let mut stand = self.stand();
        stand.retain(|(name, _)| name != kennung);
        self.ablegen(stand)
    }

    fn portwert(wert: Option<&JsonWert>) -> Option<u16> {
        match wert {
            Some(JsonWert::Ganz(ziffern)) => ziffern.parse().ok(),
            _ => None,
        }
    }

    fn belegt(wert: Option<&JsonWert>) -> Option<f64> {
        match wert {
            Some(JsonWert::Ganz(ziffern)) => ziffern.parse().ok(),
            Some(JsonWert::Komma(zahl)) => Some(*zahl),
            _ => None,
        }
    }

    fn port(&self, kennung: &str) -> Result<u16, String> {
        let stand = self.stand();
        let eigener = stand.iter().find(|(name, _)| name == kennung).and_then(|(_, eintrag)| Self::portwert(eintrag.feld("port")));
        if let Some(port) = eigener.filter(|port| Self::PORTE.contains(port)) {
            return Ok(port);
        }
        let belegt: Vec<f64> = stand.iter().filter_map(|(_, eintrag)| Self::belegt(eintrag.feld("port"))).collect();
        Self::PORTE.clone().find(|port| !belegt.contains(&f64::from(*port))).ok_or_else(|| format!("Alle {} Vorschau-Ports sind belegt", Self::PORTE.len()))
    }

    fn art(ordner: &Path) -> Option<&'static str> {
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

    fn programm(ordner: &Path) -> Result<String, String> {
        let fehlt = || "Cargo.toml nennt kein Paket, das sich starten lässt".to_string();
        let text = fs::read_to_string(ordner.join("Cargo.toml")).map_err(|_| fehlt())?;
        let manifest = TomlLeser::lesen(&text).map_err(|_| fehlt())?;
        manifest.feld("package").and_then(|paket| paket.feld("name")).map(|name| Projektliste::wort(Some(name))).ok_or_else(fehlt)
    }

    fn finden(programm: &str) -> String {
        if programm.contains('/') {
            return programm.to_string();
        }
        let pfad = Self::UMGEBUNG.iter().find(|(name, _)| *name == "PATH").map_or("", |(_, wert)| *wert);
        pfad.split(':')
            .map(|ordner| Path::new(if ordner.is_empty() { "." } else { ordner }).join(programm))
            .find(|kandidat| fs::metadata(kandidat).is_ok_and(|art| art.is_file() && art.permissions().mode() & 0o111 != 0))
            .map_or_else(|| programm.to_string(), |kandidat| kandidat.to_string_lossy().into_owned())
    }

    fn ende(text: &str, laenge: usize) -> String {
        let text = text.trim_matches(Projektliste::leer);
        let zahl = text.chars().count();
        text.chars().skip(zahl.saturating_sub(laenge)).collect()
    }

    fn als(&self, befehl: &[OsString], ordner: &Path, zeit: Duration) -> Result<String, String> {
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

    fn worte(teile: &[&str]) -> Vec<OsString> {
        teile.iter().map(OsString::from).collect()
    }

    fn bauen(&self, art: &str, ordner: &Path) -> Result<(), String> {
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

    fn antwortet(&self, port: u16, warten: Duration) -> bool {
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

    fn dienst(&self, argumente: &[&str]) -> Result<(), String> {
        let mut alle = vec!["systemctl"];
        alle.extend_from_slice(argumente);
        Befehl::neu(alle).mit_zeit(Self::DIENSTZEIT).roh(&self.prozess).map(|_| ()).map_err(|fehlschlag| fehlschlag.to_string())
    }

    fn einrichten(&self) -> Result<(), String> {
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

    fn melden(&self, text: &str, kennung: &str) {
        Self::log("meldung", &[("wo", kennung), ("ergebnis", text)]);
        let Some(tagebuch) = &self.tagebuch else { return };
        if let Err(fehler) = tagebuch.schreiben("vorschau", text, kennung) {
            Self::log("tagebuch", &[("wo", kennung), ("ergebnis", &format!("nicht geschrieben: {fehler}"))]);
        }
    }

    fn alle(&self) -> i32 {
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

    fn einspielen(&self, projekt: &Projekt) {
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

    fn erneuern(&self, projekt: &Projekt) -> Result<String, String> {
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

    fn zurueck(&self, kennung: &str, frueher: &JsonWert, vorher: bool) -> Result<(), String> {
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

    fn entfernen(&self, kennung: &str) -> Result<(), String> {
        self.dienst(&["disable", "--now", &Self::dienstname(kennung)])?;
        let code = self.ort(Self::CODE);
        for ordner in [code.join(kennung), code.join(format!("{kennung}.neu")), code.join(format!("{kennung}.alt")), code.join(format!("{kennung}.kaputt")), self.ort(Self::DATEN).join(kennung)] {
            let _ = fs::remove_dir_all(ordner);
        }
        self.vergessen(kennung).map_err(|fehler| fehler.to_string())?;
        self.melden("Vorschau entfernt", kennung);
        Ok(())
    }

    fn zeigen(&self, kennung: &str) -> Result<Befehl, String> {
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

struct Ampel {
    laeufe: Vec<(String, Option<String>, Option<String>)>,
}

impl Ampel {
    const FERTIG: &'static str = "completed";
    const ROT: &'static [&'static str] = &["failure", "cancelled", "timed_out", "action_required", "startup_failure"];
    const FELDER: &'static [&'static str] = &["name", "status", "conclusion"];

    fn lesen(antwort: &JsonWert) -> Result<Self, String> {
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

    fn leer(&self) -> bool {
        self.laeufe.is_empty()
    }

    fn fertig(&self) -> bool {
        !self.leer() && self.laeufe.iter().all(|(_, status, _)| status.as_deref() == Some(Self::FERTIG))
    }

    fn rot(&self) -> Vec<String> {
        self.laeufe.iter().filter(|(_, _, schluss)| schluss.as_deref().is_some_and(|schluss| Self::ROT.contains(&schluss))).map(|(name, _, _)| name.clone()).collect()
    }
}

struct Entscheidung {
    art: String,
    status: Option<String>,
    gleich: bool,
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
    const ERLAUBT: &'static [(&'static str, &'static [&'static str])] = &[("freigeben", &["wartet"]), ("ablehnen", &["wartet"]), ("nochmal", &["frage"]), ("verwerfen", &["wartet", "frage"])];

    fn erlaubt(art: &str) -> Option<&'static [&'static str]> {
        Self::ERLAUBT.iter().find(|(bekannt, _)| *bekannt == art).map(|(_, stufen)| *stufen)
    }

    fn gleich(links: Option<&JsonWert>, rechts: Option<&JsonWert>) -> bool {
        links.map(|wert| JsonSchreiber::ZEILE.text(wert)) == rechts.map(|wert| JsonSchreiber::ZEILE.text(wert))
    }

    fn aus(brief: &JsonWert, eintrag: &JsonWert) -> Self {
        let art = match brief.feld("art") {
            Some(JsonWert::Text(art)) => art.clone(),
            _ => String::new(),
        };
        Self { art, status: Stand::status(eintrag).map(str::to_string), gleich: Self::gleich(brief.feld("sha"), eintrag.feld("sha")) }
    }
}

struct Freigabebrief {
    repo: bool,
}

impl Part for Freigabebrief {
    type Level = Tier<3>;
    const NAME: &'static str = "Freigabebrief";
    const RULES: &'static [Rule<Self>] = &[Rule { text: "Projekt hat ein GitHub-Repository", holds: |brief| brief.repo }];
}

impl Domain for Freigabebrief {}

struct Freigabe<P: Prozess = Prozesse, A: Anfrage = Https> {
    wurzel: PathBuf,
    autor: String,
    mail: String,
    programm: PathBuf,
    tagebuch: Option<Tagebuch>,
    prozess: P,
    anfrage: A,
    uhr: fn() -> f64,
    warten: Duration,
    ohne_tests: Duration,
    takt: Duration,
}

impl<P: Prozess, A: Anfrage> Part for Freigabe<P, A> {
    type Level = Tier<3>;
    const NAME: &'static str = "Freigabe";
}

impl<P: Prozess, A: Anfrage> Domain for Freigabe<P, A> {}

impl Freigabe {
    fn neu() -> Self {
        let tagebuch = Ort::umgebung().ok().map(|ort| Tagebuch::fuer(&ort));
        Self::mit(PathBuf::from("/"), &Einstellungen::laden(), tagebuch, Prozesse, Https)
    }
}

type Werkzeuge<P, A> = (Git<P>, GitHub<A>);

impl<P: Prozess + Clone, A: Anfrage + Clone> Freigabe<P, A> {
    const GRENZE: i64 = 3;
    const WARTEN: Duration = Duration::from_secs(45 * 60);
    const OHNE_TESTS: Duration = Duration::from_secs(5 * 60);
    const TAKT: Duration = Duration::from_secs(30);
    const PAKETZEIT: Duration = Duration::from_secs(600);
    const ARCHIVZEIT: Duration = Duration::from_secs(300);
    const VEROEFFENTLICHEN: Duration = Duration::from_secs(3600);
    const GEBAUT: &'static [&'static str] = &[".cargo_vcs_info.json", "Cargo.toml.orig"];
    const TITEL: &'static str = "Reparatur der Prüfstrecke";
    const TITELLAENGE: usize = 120;
    const GRUNDLAENGE: usize = 2000;
    const MELDUNG: usize = 600;
    const BERICHT: usize = 50_000;
    const RELEASE: usize = 200;
    const SHA: usize = 12;
    const KAESTEN: &'static [(&'static str, &'static [&'static str], &'static [&'static str])] =
        &[(Ort::VORSCHLAEGE, &["neu", "nacharbeit"], &["frage"]), (Ort::ENTSCHEIDUNGEN, &["freigeben", "ablehnen", "nochmal", "verwerfen"], &["gruenden", "entfernen"])];

    fn mit(wurzel: PathBuf, einstellungen: &Einstellungen, tagebuch: Option<Tagebuch>, prozess: P, anfrage: A) -> Self {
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

    fn ort(&self, fest: &str) -> PathBuf {
        self.wurzel.join(fest.trim_start_matches('/'))
    }

    fn dauer(beginn: Instant) -> String {
        format!("{:.1} s", beginn.elapsed().as_secs_f64())
    }

    fn jetzt(&self) -> i64 {
        let zeit = (self.uhr)();
        if zeit.is_finite() { zeit.floor() as i64 } else { 0 }
    }

    fn liste(&self) -> Projektliste {
        Projektliste::oeffnen(&self.ort(Ort::PROJEKTLISTE))
    }

    fn projekt(&self, liste: &Projektliste, kennung: &str) -> Projekt {
        Projekt::aus(liste, kennung, &self.ort(Ort::PROJEKTE), &self.ort(Ort::REGELN), self.programm.clone())
    }

    fn stand(&self) -> Stand {
        Stand::oeffnen(&self.ort(Ort::STAND))
    }

    fn tafel(felder: Vec<(&str, JsonWert)>) -> JsonWert {
        JsonWert::Tafel(felder.into_iter().map(|(name, wert)| (name.to_owned(), wert)).collect())
    }

    fn text(wert: &str) -> JsonWert {
        JsonWert::Text(wert.to_owned())
    }

    fn kuerzen(text: &str, laenge: usize) -> String {
        text.chars().take(laenge).collect()
    }

    fn feld(eintrag: &JsonWert, name: &str) -> Result<String, String> {
        eintrag.feld(name).map(|wert| Projektliste::wort(Some(wert))).ok_or_else(|| format!("'{name}'"))
    }

    fn roh(eintrag: &JsonWert, name: &str) -> Result<JsonWert, String> {
        eintrag.feld(name).cloned().ok_or_else(|| format!("'{name}'"))
    }

    fn wahr_oder(wert: Option<&JsonWert>, sonst: &str) -> String {
        wert.filter(|wert| KiKasse::wahr(wert)).map_or_else(|| sonst.to_string(), |wert| Projektliste::wort(Some(wert)))
    }

    fn setzen(&self, kennung: &str, eintrag: &JsonWert, felder: Vec<(&str, JsonWert)>) -> Result<(), String> {
        let mut neu = eintrag.clone();
        for (name, wert) in felder {
            neu.setzen(name, wert);
        }
        let datei = self.ort(Ort::STAND);
        Stand::oeffnen(&datei).setzen(kennung, neu, (self.uhr)()).map_err(|fehler| format!("{} ließ sich nicht schreiben: {fehler}", datei.display()))
    }

    fn tagebuch(&self, text: &str, kennung: &str) {
        Self::log("tagebuch", &[("wo", kennung), ("ergebnis", text)]);
        let Some(tagebuch) = &self.tagebuch else { return };
        if let Err(fehler) = tagebuch.schreiben("freigabe", text, kennung) {
            Self::log("tagebuch", &[("wo", kennung), ("ergebnis", &format!("nicht geschrieben: {fehler}"))]);
        }
    }

    fn eilmeldung(titel: &str, text: &str) {
        Self::log("eilmeldung", &[("ergebnis", titel), ("text", text), ("melder", "in Rust noch nicht angeschlossen, nur im Protokoll")]);
    }

    fn einwerfen(&self, ordner: &str, felder: Vec<(&str, JsonWert)>) -> Result<(), String> {
        let kasten = self.ort(ordner);
        let pfad = Briefkasten::neu(&kasten).einwerfen(&Self::tafel(felder)).map_err(|fehler| format!("Brief nach {} nicht eingeworfen: {fehler}", kasten.display()))?;
        Self::log("brief", &[("wo", &pfad.to_string_lossy()), ("ergebnis", "eingeworfen")]);
        Ok(())
    }

    fn schluessel(&self, projekt: &Projekt, name: &str) -> Result<String, String> {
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

    fn werkzeuge(&self, projekt: &Projekt) -> Result<Werkzeuge<P, A>, String> {
        let schluessel = self.schluessel(projekt, "github-token")?;
        let git = Git::mit(self.ort(Ort::ARBEIT).join(&projekt.kennung), Some(&schluessel), Git::<P>::QUELLE, self.prozess.clone());
        Ok((git, GitHub::mit(projekt.repo().unwrap_or_default(), Some(&schluessel), self.anfrage.clone())))
    }

    fn git(git: &Git<P>, argumente: &[&str]) -> Result<String, String> {
        git.aufruf(argumente, None).map_err(|fehlschlag| fehlschlag.to_string())
    }

    fn einreichen(&self, git: &Git<P>, nachricht: &str) -> Result<String, String> {
        let (name, mail) = (format!("user.name={}", self.autor), format!("user.email={}", self.mail));
        Self::git(git, &["-c", &name, "-c", &mail, "commit", "--quiet", "-m", nachricht])
    }

    fn github(github: &GitHub<A>, methode: &str, pfad: &str, daten: Option<&JsonWert>) -> Result<JsonWert, String> {
        github.aufrufen(methode, pfad, daten, true).map_err(|fehler| fehler.to_string())
    }

    fn ampel(github: &GitHub<A>, sha: &str) -> Result<Ampel, String> {
        let antwort = github.aufrufen("GET", &format!("/commits/{sha}/check-runs?per_page=100"), None, false).map_err(|fehler| fehler.to_string())?;
        Ampel::lesen(&antwort)
    }

    fn version(ordner: &Path) -> Result<String, String> {
        ["Cargo.toml", "pyproject.toml"]
            .iter()
            .map(|name| ordner.join(name))
            .find(|datei| datei.is_file())
            .and_then(|datei| Fassung::datei(&datei).ok())
            .and_then(|text| Fassung::lesen(&text))
            .ok_or_else(|| "Version in Cargo.toml oder pyproject.toml nicht gefunden".to_string())
    }

    fn umschreiben(pfad: &Path, aendern: impl FnOnce(&str) -> String) -> Result<(), String> {
        let text = Fassung::datei(pfad).map_err(|fehler| format!("{} nicht lesbar: {fehler}", pfad.display()))?;
        fs::write(pfad, aendern(&text)).map_err(|fehler| format!("{} ließ sich nicht schreiben: {fehler}", pfad.display()))
    }

    fn anheben(ordner: &Path, alt: &str, neu: &str) -> Result<(), String> {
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

    fn chronik(&self, ordner: &Path, version: &str, titel: &str, bericht: &Path) -> Result<(), String> {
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

    fn paketinhalt(&self, projekt: &Projekt, git: &Git<P>) -> Result<bool, String> {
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

    fn etikett(version: &str, paket: bool) -> String {
        if paket { version.to_string() } else { "(nur GitHub)".to_string() }
    }

    fn beschreibung(projekt: &Projekt, zweig: &str, bericht: &str) -> String {
        let zahl = bericht.chars().count();
        let ende: String = bericht.chars().skip(zahl.saturating_sub(Self::BERICHT)).collect();
        format!(
            "Vorschlag der Prüfstrecke auf dem Tower. Der Tower hat ihn schon selbst geprüft (Format, Clippy, Tests, Miri, Fuzz). Sind die Tests auf GitHub grün, wird er vollautomatisch übernommen und veröffentlicht.\n\nZum Ausprobieren in einem anderen Projekt:\n\n```toml\n{} = {{ git = \"https://github.com/{}\", branch = \"{zweig}\" }}\n```\n\n<details><summary>Bericht der KI</summary>\n\n{ende}\n\n</details>\n",
            projekt.kennung,
            projekt.repo().unwrap_or_default()
        )
    }

    fn titel(wert: Option<&JsonWert>) -> String {
        Self::kuerzen(Self::wahr_oder(wert, Self::TITEL).trim().trim_end_matches('.'), Self::TITELLAENGE)
    }

    fn vorschlagen(&self, projekt: &Projekt, brief: &JsonWert) -> Result<(), String> {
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

    fn automatisch(&self, projekt: &Projekt) -> Result<(), String> {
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

    fn paket(eintrag: &JsonWert) -> bool {
        eintrag.feld("paket").is_none_or(KiKasse::wahr)
    }

    fn veroeffentlichen(&self, projekt: &Projekt, eintrag: &JsonWert) -> Result<(), String> {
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

    fn release(&self, projekt: &Projekt, github: &GitHub<A>, eintrag: &JsonWert, sha: &str) {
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

    fn einspielen(&self, projekt: &Projekt, eintrag: &JsonWert, git: &Git<P>, sha: &str) -> Result<(), String> {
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

    fn zurueckmelden(&self, projekt: &Projekt, eintrag: &JsonWert, ok: bool, grund: &str) -> Result<(), String> {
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

    fn pruefen(&self, projekt: &Projekt, brief: &JsonWert) -> Result<JsonWert, String> {
        let eintrag = self.stand().projekt(&projekt.kennung);
        match Entscheidung::aus(brief, &eintrag).broken().first() {
            Some(fehlt) => Err((*fehlt).to_string()),
            None => Ok(eintrag),
        }
    }

    fn freigeben(&self, projekt: &Projekt, brief: &JsonWert) -> Result<(), String> {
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

    fn ablehnungen(eintrag: &JsonWert) -> Result<Vec<JsonWert>, String> {
        match eintrag.feld("ablehnungen") {
            Some(JsonWert::Liste(liste)) => Ok(liste.clone()),
            Some(_) => Err("ablehnungen ist keine Liste".into()),
            None => Err("'ablehnungen'".into()),
        }
    }

    fn naechste_runde(eintrag: &JsonWert) -> Result<JsonWert, String> {
        match eintrag.feld("runde") {
            Some(JsonWert::Ganz(ziffern)) => {
                Fassung::ganzzahl(ziffern).and_then(|runde| runde.checked_add(1)).map(|runde| JsonWert::Ganz(runde.to_string())).ok_or_else(|| format!("Runde {ziffern} ist zu groß"))
            }
            Some(_) => Err("runde ist keine ganze Zahl".into()),
            None => Err("'runde'".into()),
        }
    }

    fn grund(brief: &JsonWert) -> String {
        Self::kuerzen(Self::wahr_oder(brief.feld("grund"), "").trim(), Self::GRUNDLAENGE)
    }

    fn ablehnung(&self, grund: &str) -> JsonWert {
        Self::tafel(vec![("grund", Self::text(grund)), ("zeit", JsonWert::Komma((self.uhr)()))])
    }

    fn ablehnen(&self, projekt: &Projekt, brief: &JsonWert) -> Result<(), String> {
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

    fn nochmal(&self, projekt: &Projekt, brief: &JsonWert) -> Result<(), String> {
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

    fn verwerfen(&self, projekt: &Projekt, brief: &JsonWert) -> Result<(), String> {
        let eintrag = self.pruefen(projekt, brief)?;
        let (_, github) = self.werkzeuge(projekt)?;
        Self::github(&github, "PATCH", &format!("/pulls/{}", Self::feld(&eintrag, "pr")?), Some(&Self::tafel(vec![("state", Self::text("closed"))])))?;
        self.setzen(&projekt.kennung, &eintrag, vec![("status", Self::text("verworfen")), ("meldung", Self::text(""))])?;
        self.tagebuch(&format!("du hast {} verworfen", Self::feld(&eintrag, "version")?), &projekt.kennung);
        Ok(())
    }

    fn entscheiden(&self, art: &str, projekt: &Projekt, brief: &JsonWert) -> Result<(), String> {
        match art {
            "neu" | "nacharbeit" => self.vorschlagen(projekt, brief),
            "freigeben" => self.freigeben(projekt, brief),
            "ablehnen" => self.ablehnen(projekt, brief),
            "nochmal" => self.nochmal(projekt, brief),
            "verwerfen" => self.verwerfen(projekt, brief),
            _ => Err(format!("{art} kennt die Rust-Freigabe nicht")),
        }
    }

    fn bearbeiten(&self, brief: &Brief, eigene: &[&str], fremde: &[&str], liste: &Projektliste) -> String {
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

    fn bearbeiten_mit(&self, daten: Option<&JsonWert>, art: &str, brief: &Brief, eigene: &[&str], liste: &Projektliste) -> String {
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

    fn wiederaufnehmen(&self, liste: &Projektliste) {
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

    fn alle(&self) -> i32 {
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

struct Aktualisierungsbrief {
    root: bool,
    paket: String,
    bekannt: bool,
    selbst: bool,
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
    const ENDUNG: &'static str = ".tar";
    const SHA: usize = 12;

    fn paket_passt(name: &str) -> bool {
        let Some(kern) = name.strip_suffix(Self::ENDUNG).filter(|kern| kern.is_ascii() && kern.len() > Self::SHA + 1) else { return false };
        let (vorn, sha) = kern.split_at(kern.len() - Self::SHA);
        let Some(vorn) = vorn.strip_suffix('-') else { return false };
        sha.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)) && !vorn.is_empty() && vorn.bytes().all(|byte| byte.is_ascii_digit() || byte == b'-')
    }
}

struct Aktualisierung<P: Prozess = Prozesse, A: Anfrage = Lokal, B: Besitzer = Chown> {
    wurzel: PathBuf,
    port: u16,
    tagebuch: Option<Tagebuch>,
    prozess: P,
    anfrage: A,
    besitzer: B,
    uhr: fn() -> f64,
    root: fn() -> bool,
    warten: Duration,
    takt: Duration,
}

impl<P: Prozess, A: Anfrage, B: Besitzer> Part for Aktualisierung<P, A, B> {
    type Level = Tier<3>;
    const NAME: &'static str = "Aktualisierung";
}

impl<P: Prozess, A: Anfrage, B: Besitzer> Domain for Aktualisierung<P, A, B> {}

impl Aktualisierung {
    fn neu() -> Self {
        let ort = Ort::umgebung().ok();
        let port = ort.as_ref().map_or(Ort::STANDARDPORT, Ort::port);
        Self::mit(PathBuf::from("/"), port, ort.map(|ort| Tagebuch::fuer(&ort)), Prozesse, Lokal, Chown)
    }
}

impl<P: Prozess, A: Anfrage, B: Besitzer> Aktualisierung<P, A, B> {
    const PAKET: &'static str = "/opt/strecke.paket";
    const PROBE: u16 = 8443;
    const EINHEIT: &'static str = "werft-probe.service";
    const SEITE: &'static str = "pruef-seite.service";
    const WARTEN: Duration = Duration::from_secs(45);
    const TAKT: Duration = Duration::from_secs(1);
    const VERSUCH: Duration = Duration::from_secs(5);
    const UEBERSETZEN: Duration = Duration::from_secs(120);
    const NEUSTART: Duration = Duration::from_secs(90);
    const ALTER: f64 = 86_400.0;
    const WEG: &'static [&'static str] = &["systemd", "tower-pruef"];
    const SEITEN: &'static [&'static str] = &["/api/status", "/", "/app.js", "/styles.css"];
    const UMGEBUNG: &'static [&'static str] = &["HOME=/srv/seite", "PATH=/usr/local/bin:/usr/bin:/bin"];
    const PYTHON: &'static str = "python3";
    const ORDNERRECHT: u32 = 0o755;
    const DATEIRECHT: u32 = 0o644;
    const AUSZUG: usize = 600;
    const MELDUNG: usize = 600;

    fn mit(wurzel: PathBuf, port: u16, tagebuch: Option<Tagebuch>, prozess: P, anfrage: A, besitzer: B) -> Self {
        Self { wurzel, port, tagebuch, prozess, anfrage, besitzer, uhr: Uhr::jetzt, root: Startpaket::als_root, warten: Self::WARTEN, takt: Self::TAKT }
    }

    fn ort(&self, fest: &str) -> PathBuf {
        self.wurzel.join(fest.trim_start_matches('/'))
    }

    fn dauer(beginn: Instant) -> String {
        format!("{:.1} s", beginn.elapsed().as_secs_f64())
    }

    fn alle(&self) -> i32 {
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

    fn projekt(&self, liste: &Projektliste, kennung: &str) -> Projekt {
        let programm = env::current_exe().unwrap_or_else(|_| Path::new(Ort::PROGRAMM).join("werft"));
        Projekt::aus(liste, kennung, &self.ort(Ort::PROJEKTE), &self.ort(Ort::REGELN), programm)
    }

    fn paketname(daten: &JsonWert) -> String {
        daten.feld("paket").map(|wert| Projektliste::wort(Some(wert))).unwrap_or_default()
    }

    fn alte_pakete(&self) {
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

    fn wegraeumen(&self, brief: &Brief) {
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

    fn einspielen(&self, projekt: &Projekt, brief: &JsonWert) -> String {
        let eintrag = Stand::oeffnen(&self.ort(Ort::STAND)).projekt(&projekt.kennung);
        let ergebnis = self.auspacken(&self.ort(Ort::PAKETE).join(Self::paketname(brief))).and_then(|()| self.probe()).and_then(|()| self.umschalten());
        let grund = ergebnis.err().unwrap_or_default();
        self.ende(projekt, &eintrag, brief, grund.is_empty(), &grund)
    }

    fn rechte(pfad: &Path) -> io::Result<()> {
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

    fn auspacken(&self, datei: &Path) -> Result<(), String> {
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

    fn dienst(&self, argumente: &[&str], zeit: Duration) -> Option<Ausgabe> {
        let mut alle = vec!["systemctl"];
        alle.extend_from_slice(argumente);
        Befehl::neu(alle).mit_zeit(zeit).roh(&self.prozess).ok()
    }

    fn probe(&self) -> Result<(), String> {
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

    fn seite(&self, port: u16, pfad: &str) -> bool {
        let gesuch = Gesuch::neu("GET", format!("{}{port}{pfad}", Lokal::ADRESSE), Self::VERSUCH);
        let Ok(antwort) = gesuch.schicken(&self.anfrage) else { return false };
        antwort.erfolg() && (pfad != "/api/status" || JsonLeser::lesen(&antwort.inhalt).is_ok_and(|daten| daten.feld("projekte").is_some()))
    }

    fn antwortet(&self, port: u16, probe: bool) -> bool {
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

    fn umschalten(&self) -> Result<(), String> {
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

    fn ende(&self, projekt: &Projekt, eintrag: &JsonWert, brief: &JsonWert, ok: bool, grund: &str) -> String {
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

struct Einrichtungslage {
    root: bool,
    ubuntu: bool,
    python: bool,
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

type Schritt<E> = (&'static str, fn(&E) -> bool, fn(&E) -> Result<(), String>);

struct Einrichtung<P: Prozess = Prozesse, B: Besitzer = Chown> {
    wurzel: PathBuf,
    code: PathBuf,
    programm: PathBuf,
    prozess: P,
    besitzer: B,
    root: fn() -> bool,
}

impl<P: Prozess, B: Besitzer> Part for Einrichtung<P, B> {
    type Level = Tier<3>;
    const NAME: &'static str = "Einrichtung";
}

impl<P: Prozess, B: Besitzer> Domain for Einrichtung<P, B> {}

impl Einrichtung {
    fn neu() -> Self {
        let arbeit = env::current_dir().map(|ordner| ordner.join("strecke")).ok().filter(|ordner| ordner.join("strecke.py").is_file());
        let code = arbeit.unwrap_or_else(|| Ort::umgebung().map_or_else(|_| PathBuf::from(Ort::PROGRAMM), |ort| ort.code().to_path_buf()));
        let programm = env::current_exe().unwrap_or_else(|_| Path::new(Ort::PROGRAMM).join("werft"));
        Self::mit(PathBuf::from("/"), code, programm, Prozesse, Chown)
    }
}

impl<P: Prozess + Clone, B: Besitzer> Einrichtung<P, B> {
    const PAKETE: &'static [&'static str] = &["git", "curl", "jq", "perl", "lsof", "openssl", "ufw", "build-essential", "pkg-config", "python3", "ca-certificates", "iproute2", "unzip"];
    const BENUTZER: &'static [(&'static str, &'static [&'static str])] = &[("pruef", &[]), ("seite", &[]), ("freigabe", &["pruef"]), ("vorschau", &[])];
    const ORDNER: &'static [(&'static str, &'static str, &'static str, u32)] = &[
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
    const ZWISCHEN: &'static str = "/opt/strecke.einrichtung";
    const WEG: &'static [&'static str] = &["systemd", "tower-pruef", "__pycache__", ".DS_Store"];
    const NODE: &'static str = "v24.20.0";
    const PNPM: &'static str = "11.24.0";
    const RUST: &'static [(&'static str, &'static str)] = &[("pruef", "default"), ("freigabe", "minimal"), ("vorschau", "minimal")];
    const UV: &'static [&'static str] = &["pruef", "vorschau"];
    const STARTEN: &'static [&'static str] = &[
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
    const PORTE: &'static [&'static str] = &["22", "443", "9001:9020"];
    const GESCHUETZT: &'static [&'static str] = &["pruef-lauf.service", "pruef-nacharbeit.service", "pruef-seite.service", "freigabe.service", "tresor.service", "console.service"];
    const EINHEITEN: &'static str = "/etc/systemd/system";
    const OS: &'static str = "/etc/os-release";
    const CLAUDE_HEIM: &'static str = "/root/werft-claude";
    const STARTPAKET_QUELLE: &'static str = "/root/werft-startpaket";
    const AKTIV: &'static str = "Status: active";
    const ZEIT: Duration = Duration::from_secs(1800);
    const ALS_ZEIT: Duration = Duration::from_secs(3600);
    const KURZ: Duration = Duration::from_secs(10);
    const MELDUNG: usize = 800;
    const DATEIRECHT: u32 = 0o644;
    const ORDNERRECHT: u32 = 0o755;
    const PROGRAMMRECHT: u32 = 0o755;
    const PRIVAT: u32 = 0o700;
    const SCHRITTE: &'static [Schritt<Self>] = &[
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

    fn mit(wurzel: PathBuf, code: PathBuf, programm: PathBuf, prozess: P, besitzer: B) -> Self {
        Self { wurzel, code, programm, prozess, besitzer, root: Startpaket::als_root }
    }

    fn ort(&self, fest: &str) -> PathBuf {
        self.wurzel.join(fest.trim_start_matches('/'))
    }

    fn einstellungen(&self) -> Einstellungen {
        Einstellungen::lesen(&self.ort(Ort::EINSTELLUNGEN))
    }

    fn texte(wert: Option<&JsonWert>) -> Vec<String> {
        match wert {
            Some(JsonWert::Liste(werte)) => werte.iter().map(|wert| Projektliste::wort(Some(wert))).collect(),
            _ => Vec::new(),
        }
    }

    fn werkzeug(&self, name: &str, standard: &str) -> String {
        match self.einstellungen().wert(name) {
            Some(JsonWert::Text(wert)) if !wert.trim().is_empty() => wert.trim().to_string(),
            _ => standard.to_string(),
        }
    }

    fn befehl(&self, argumente: &[&str], umgebung: &[(&str, &str)], zeit: Duration) -> Result<Ausgabe, String> {
        let mut befehl = Befehl::neu(argumente.iter().copied()).mit_zeit(zeit);
        if !umgebung.is_empty() {
            let mut alle: Vec<(OsString, OsString)> = env::vars_os().filter(|(name, _)| !umgebung.iter().any(|(eigen, _)| name == eigen)).collect();
            alle.extend(umgebung.iter().map(|(name, wert)| (OsString::from(name), OsString::from(wert))));
            befehl = befehl.mit_umgebung(alle);
        }
        befehl.roh(&self.prozess).map_err(|fehlschlag| fehlschlag.to_string())
    }

    fn pflicht(&self, argumente: &[&str], umgebung: &[(&str, &str)], zeit: Duration) -> Result<String, String> {
        let ausgabe = self.befehl(argumente, umgebung, zeit)?;
        if ausgabe.code == 0 {
            return Ok(ausgabe.aus);
        }
        let meldung = if ausgabe.fehler.trim().is_empty() { ausgabe.aus.trim() } else { ausgabe.fehler.trim() };
        let zahl = meldung.chars().count();
        let ende: String = meldung.chars().skip(zahl.saturating_sub(Self::MELDUNG)).collect();
        Err(format!("{} scheiterte: {ende}", argumente.iter().take(4).copied().collect::<Vec<_>>().join(" ")))
    }

    fn gelingt(&self, argumente: &[&str]) -> bool {
        self.befehl(argumente, &[], Self::ZEIT).is_ok_and(|ausgabe| ausgabe.code == 0)
    }

    fn knoten(&self, heim: &str) -> String {
        format!("{heim}/.nvm/versions/node/{}/bin", self.werkzeug("node", Self::NODE))
    }

    fn als(&self, benutzer: &str, skript: &str) -> Result<String, String> {
        let heim = format!("/srv/{benutzer}");
        let pfad = format!("PATH={heim}/.cargo/bin:{heim}/.local/bin:{}:/usr/bin:/bin", self.knoten(&heim));
        let heimat = format!("HOME={heim}");
        self.pflicht(&["runuser", "-u", benutzer, "--", "env", "-i", &heimat, "TMPDIR=/tmp", "LANG=C.UTF-8", &pfad, "sh", "-c", skript], &[], Self::ALS_ZEIT)
    }

    fn lage(&self) -> Einrichtungslage {
        let ubuntu = fs::read_to_string(self.ort(Self::OS)).is_ok_and(|text| text.to_lowercase().contains("ubuntu"));
        let python = self.gelingt(&["python3", "-c", "import sys; sys.exit(0 if sys.version_info >= (3, 12) else 1)"]);
        Einrichtungslage { root: (self.root)(), ubuntu, python }
    }

    fn ausfuehren(&self, nur_pruefen: bool, aus: &mut dyn io::Write) -> Result<i32, String> {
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

    fn pakete_fehlen(&self) -> bool {
        Self::PAKETE.iter().any(|paket| !self.gelingt(&["dpkg", "-s", paket]))
    }

    fn pakete(&self) -> Result<(), String> {
        let umgebung = [("DEBIAN_FRONTEND", "noninteractive")];
        self.pflicht(&["apt-get", "update", "-q"], &umgebung, Self::ZEIT)?;
        let mut argumente = vec!["apt-get", "install", "-y", "-q"];
        argumente.extend_from_slice(Self::PAKETE);
        self.pflicht(&argumente, &umgebung, Self::ZEIT).map(|_| ())
    }

    fn benutzer_fehlen(&self) -> bool {
        Self::BENUTZER.iter().any(|(name, gruppen)| match self.befehl(&["id", "-nG", name], &[], Self::ZEIT) {
            Ok(ausgabe) if ausgabe.code == 0 => !gruppen.iter().all(|gruppe| ausgabe.aus.split_whitespace().any(|vorhanden| vorhanden == *gruppe)),
            _ => true,
        })
    }

    fn benutzer(&self) -> Result<(), String> {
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

    fn kennungen(&self, besitzer: &str, gruppe: &str) -> Option<(u32, u32)> {
        let datenbank = Benutzerdatenbank::unter(&self.wurzel);
        let kennung = Benutzerdatenbank::suchen(&fs::read(&datenbank.passwd).ok()?, besitzer)?;
        let gruppe = Benutzerdatenbank::suchen(&fs::read(&datenbank.group).ok()?, gruppe)?;
        Some((kennung, gruppe))
    }

    fn ordner_falsch(&self) -> bool {
        use std::os::unix::fs::MetadataExt as _;
        Self::ORDNER.iter().any(|(pfad, besitzer, gruppe, modus)| {
            let Some(art) = fs::metadata(self.ort(pfad)).ok().filter(fs::Metadata::is_dir) else { return true };
            self.kennungen(besitzer, gruppe) != Some((art.uid(), art.gid())) || art.mode() & 0o7777 != *modus
        })
    }

    fn ordner(&self) -> Result<(), String> {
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

    fn einstellungen_fehlen(&self) -> bool {
        !self.ort(Ort::EINSTELLUNGEN).is_file()
    }

    fn erkennen(route: &str, schnitt: &str) -> Result<Einstellungen, String> {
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

    fn einstellungen_anlegen(&self) -> Result<(), String> {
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

    fn dateien(wurzel: &Path) -> BTreeMap<PathBuf, PathBuf> {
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

    fn code_anders(&self) -> bool {
        let ziel = self.ort(Ort::PROGRAMM);
        if self.code == ziel {
            return false;
        }
        let (neu, alt) = (Self::dateien(&self.code), Self::dateien(&ziel));
        !neu.keys().eq(alt.keys()) || neu.iter().any(|(name, pfad)| fs::read(pfad).ok() != alt.get(name).and_then(|anders| fs::read(anders).ok()))
    }

    fn code_einspielen(&self) -> Result<(), String> {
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

    fn rust_fehlt(&self) -> bool {
        !Self::RUST.iter().all(|(name, _)| self.ort(&format!("/srv/{name}/.cargo/bin/cargo")).is_file()) || !self.ort("/srv/pruef/.cargo/bin/cargo-miri").is_file()
    }

    fn rust(&self) -> Result<(), String> {
        for (name, profil) in Self::RUST {
            if !self.ort(&format!("/srv/{name}/.cargo/bin/cargo")).is_file() {
                self.als(name, &format!("curl --proto =https --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --no-modify-path --profile {profil}"))?;
            }
        }
        self.als("pruef", "rustup toolchain install nightly --profile minimal --component miri,rust-src && rustup target add wasm32-unknown-unknown").map(|_| ())
    }

    fn uv_fehlt(&self) -> bool {
        !Self::UV.iter().all(|name| self.ort(&format!("/srv/{name}/.local/bin/uv")).is_file())
    }

    fn uv(&self) -> Result<(), String> {
        for name in Self::UV {
            if !self.ort(&format!("/srv/{name}/.local/bin/uv")).is_file() {
                self.als(name, "curl -LsSf https://astral.sh/uv/install.sh | env UV_NO_MODIFY_PATH=1 sh")?;
            }
        }
        Ok(())
    }

    fn node_fehlt(&self) -> bool {
        !self.ort(&format!("{}/pnpm", self.knoten(Ort::PRUEF))).is_file() || !self.ort("/srv/pruef/.local/bin/pyright").is_file()
    }

    fn node(&self) -> Result<(), String> {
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

    fn claude_fehlt(&self) -> bool {
        !self.ort(Ort::CLAUDE).is_file()
    }

    fn claude(&self) -> Result<(), String> {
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

    fn startpaket_fehlt(&self) -> bool {
        !self.ort(Ort::PRUEF).join("claude").join("CLAUDE.md").is_file()
    }

    fn startpaket(&self) -> Result<(), String> {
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

    fn einheitsdateien(&self) -> Vec<PathBuf> {
        let mut dateien: Vec<PathBuf> = fs::read_dir(self.code.join("systemd"))
            .map(|eintraege| {
                eintraege.flatten().map(|eintrag| eintrag.path()).filter(|pfad| pfad.file_name().and_then(OsStr::to_str).is_some_and(|name| !name.starts_with('.') && name.contains('.'))).collect()
            })
            .unwrap_or_default();
        dateien.sort();
        dateien
    }

    fn sperren(&self) -> Vec<(PathBuf, String)> {
        let pfade: Vec<String> = Self::texte(self.einstellungen().wert("gesperrt")).into_iter().map(|pfad| format!("-{pfad}")).collect();
        let inhalt = if pfade.is_empty() { "[Service]\n".to_string() } else { format!("[Service]\nInaccessiblePaths={}\n", pfade.join(" ")) };
        Self::GESCHUETZT.iter().map(|einheit| (self.ort(Self::EINHEITEN).join(format!("{einheit}.d")).join("werft-sperre.conf"), inhalt.clone())).collect()
    }

    fn einheiten_anders(&self) -> bool {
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

    fn einheiten(&self) -> Result<(), String> {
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

    fn firewall_fehlt(&self) -> bool {
        let stand = self.befehl(&["ufw", "status"], &[], Self::ZEIT).map(|ausgabe| ausgabe.aus).unwrap_or_default();
        let netze = Self::texte(self.einstellungen().wert("netze"));
        !stand.contains(Self::AKTIV) || Self::PORTE.iter().any(|port| netze.iter().any(|netz| !stand.lines().any(|zeile| zeile.contains(port) && zeile.contains(netz.as_str()))))
    }

    fn firewall(&self) -> Result<(), String> {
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
struct Account {
    id: i64,
    email: String,
    name: String,
    role: String,
    active: bool,
    tenant_id: i64,
    tenant: String,
}

impl Account {
    const COLUMNS: &'static str = "a.id, a.email, a.name, a.role, a.active, a.tenant_id, t.name";

    fn row(row: &rusqlite::Row) -> rusqlite::Result<Self> {
        Ok(Self { id: row.get(0)?, email: row.get(1)?, name: row.get(2)?, role: row.get(3)?, active: row.get::<_, i64>(4)? != 0, tenant_id: row.get(5)?, tenant: row.get(6)? })
    }

    fn find(connection: &Connection, tenant_id: i64, id: i64) -> rusqlite::Result<Option<Self>> {
        connection.query_row(&format!("SELECT {} FROM account a JOIN tenant t ON t.id = a.tenant_id WHERE a.id = ?1 AND a.tenant_id = ?2", Self::COLUMNS), [id, tenant_id], Self::row).optional()
    }

    fn json(&self) -> Value {
        json!({ "id": self.id, "email": self.email, "name": self.name, "role": self.role, "active": self.active, "tenant": { "id": self.tenant_id, "name": self.tenant } })
    }
}

#[derive(Clone, Copy)]
struct Field {
    name: &'static str,
    label: &'static str,
    kind: &'static str,
    required: bool,
    min: Option<f64>,
    max: Option<f64>,
    options: &'static [(&'static str, &'static str)],
}

#[allow(dead_code)]
impl Field {
    const fn new(name: &'static str, label: &'static str, kind: &'static str) -> Self {
        Self { name, label, kind, required: false, min: None, max: None, options: &[] }
    }

    const fn required(mut self) -> Self {
        self.required = true;
        self
    }

    const fn min(mut self, value: f64) -> Self {
        self.min = Some(value);
        self
    }

    const fn max(mut self, value: f64) -> Self {
        self.max = Some(value);
        self
    }

    const fn options(mut self, options: &'static [(&'static str, &'static str)]) -> Self {
        self.options = options;
        self
    }
}

impl Field {
    const KINDS: &'static [&'static str] = &["text", "textarea", "email", "int", "number", "bool", "date", "select"];

    fn length(&self) -> Option<f64> {
        match self.kind {
            "text" => Some(200.0),
            "textarea" => Some(5000.0),
            "email" => Some(254.0),
            _ => None,
        }
    }

    fn limit(&self) -> Option<f64> {
        self.max.or_else(|| self.length())
    }

    fn json(&self) -> Value {
        let options: Vec<Value> = self.options.iter().map(|(value, label)| json!({ "value": value, "label": label })).collect();
        json!({ "name": self.name, "label": self.label, "type": self.kind, "required": self.required, "min": Number::clean(self.min), "max": Number::clean(self.limit()), "options": options })
    }

    fn read(&self, value: SqlValue) -> Value {
        match value {
            SqlValue::Integer(number) if self.kind == "bool" => Value::Bool(number != 0),
            SqlValue::Integer(number) => json!(number),
            SqlValue::Real(number) => json!(number),
            SqlValue::Text(text) => Value::String(text),
            SqlValue::Null | SqlValue::Blob(_) => Value::Null,
        }
    }
}

struct Resource {
    name: &'static str,
    label: &'static str,
    plural: &'static str,
    fields: &'static [Field],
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
    const RESERVED: &'static [&'static str] = &["auth", "users", "health", "echo", "schema"];

    fn identifier(text: &str) -> bool {
        let bytes = text.as_bytes();
        (1..=63).contains(&bytes.len()) && bytes[0].is_ascii_lowercase() && bytes.iter().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_')
    }

    fn check(&self) -> Result<(), String> {
        let problems = self.broken();
        if problems.is_empty() {
            return Ok(());
        }
        Err(format!("Ressource '{}' ist ungültig: {}.", self.name, problems.join("; ")))
    }

    fn columns(&self) -> String {
        self.fields.iter().map(|field| format!("\"{}\"", field.name)).collect::<Vec<_>>().join(", ")
    }

    fn json(&self) -> Value {
        json!({ "name": self.name, "label": self.label, "plural": self.plural, "fields": self.fields.iter().map(Field::json).collect::<Vec<_>>() })
    }

    fn item(&self, row: &rusqlite::Row) -> rusqlite::Result<Value> {
        let mut item = Map::new();
        item.insert("id".into(), json!(row.get::<_, i64>(0)?));
        for (index, field) in self.fields.iter().enumerate() {
            item.insert(field.name.into(), field.read(row.get::<_, SqlValue>(index + 1)?));
        }
        Ok(Value::Object(item))
    }

    fn find(&self, connection: &Connection, id: i64, tenant: i64) -> rusqlite::Result<Option<Value>> {
        let sql = format!("SELECT id, {} FROM \"{}\" WHERE id = ?1 AND tenant_id = ?2", self.columns(), self.name);
        connection.query_row(&sql, [id, tenant], |row| self.item(row)).optional()
    }
}

struct Resources;

impl Resources {
    const ALL: &'static [Resource] = &[];

    fn check() -> Result<(), String> {
        let names: Vec<&str> = Self::ALL.iter().map(|resource| resource.name).collect();
        if names.iter().enumerate().any(|(index, name)| names[..index].contains(name)) {
            return Err("Ressourcen-Namen müssen eindeutig sein.".into());
        }
        Self::ALL.iter().try_for_each(Resource::check)
    }
}

impl Input {
    fn values(&mut self, resource: &Resource, partial: bool) -> Vec<(&'static str, SqlValue)> {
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

    fn value(&mut self, field: &Field, value: Option<&Value>) -> Option<SqlValue> {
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

    fn bounds(&self, field: &Field, number: f64) -> Result<(), String> {
        if let Some(min) = field.min.filter(|min| number < *min) {
            return Err(format!("Mindestens {}.", Number::text(min)));
        }
        if let Some(max) = field.max.filter(|max| number > *max) {
            return Err(format!("Höchstens {}.", Number::text(max)));
        }
        Ok(())
    }

    fn date(text: &str) -> bool {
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

impl FromRequestParts<AppState> for Account {
    type Rejection = Problem;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Problem> {
        if let Some(account) = parts.extensions.get::<Account>() {
            return Ok(account.clone());
        }
        let token = Cookies::get(&parts.headers, state.auth.cookie).ok_or_else(Problem::unauthorized)?;
        let digest = Secret::digest(&token);
        let now = Auth::now();
        let sql = format!("SELECT {} FROM session s JOIN account a ON a.id = s.account_id JOIN tenant t ON t.id = a.tenant_id WHERE s.id = ?1 AND s.expires > ?2 AND a.active = 1", Account::COLUMNS);
        let account = state.database.run(move |connection| connection.query_row(&sql, params![digest, now], Account::row).optional()).await?.ok_or_else(Problem::unauthorized)?;
        parts.extensions.insert(account.clone());
        Ok(account)
    }
}

struct Admin(Account);

impl FromRequestParts<AppState> for Admin {
    type Rejection = Problem;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Problem> {
        let account = Account::from_request_parts(parts, state).await?;
        if account.role != "admin" {
            return Err(Problem::forbidden());
        }
        Ok(Self(account))
    }
}

struct Auth {
    cookie: &'static str,
    attributes: &'static str,
    proxy: bool,
    pair: Throttle,
    target: Throttle,
    source: Throttle,
    dummy: String,
}

impl Auth {
    fn new(settings: &Settings) -> Result<Self, String> {
        let attributes = if settings.production { "; Path=/; HttpOnly; SameSite=Lax; Secure" } else { "; Path=/; HttpOnly; SameSite=Lax" };
        let seed = Secret::token().ok_or("Zufallsquelle nicht verfügbar.")?;
        Ok(Self {
            cookie: settings.session_cookie(),
            attributes,
            proxy: settings.proxy,
            pair: Throttle::new(5, 900),
            target: Throttle::new(20, 900),
            source: Throttle::new(100, 900),
            dummy: Passwords::hash(&seed).ok_or("Passwort-Verfahren nicht verfügbar.")?,
        })
    }

    fn now() -> i64 {
        SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |time| time.as_secs() as i64)
    }

    fn insert(connection: &Connection, account_id: i64, digest: &str) -> rusqlite::Result<()> {
        let now = Self::now();
        connection.execute("DELETE FROM session WHERE expires <= ?1", [now])?;
        connection.execute("INSERT INTO session (id, account_id, expires) VALUES (?1, ?2, ?3)", params![digest, account_id, now + Settings::SESSION_SECONDS])?;
        Ok(())
    }

    fn remember(&self, token: &str) -> Result<HeaderValue, Problem> {
        HeaderValue::from_str(&format!("{}={token}{}; Max-Age={}", self.cookie, self.attributes, Settings::SESSION_SECONDS)).map_err(|_| Problem::internal())
    }

    fn forget(&self) -> Result<HeaderValue, Problem> {
        HeaderValue::from_str(&format!("{}={}; Max-Age=0", self.cookie, self.attributes)).map_err(|_| Problem::internal())
    }

    fn brake(gates: &[(&Throttle, &str)]) -> Result<(), Problem> {
        let waits: Vec<u64> = gates.iter().map(|(throttle, key)| throttle.take(key)).collect();
        let wait = waits.iter().copied().max().unwrap_or(0);
        if wait == 0 {
            return Ok(());
        }
        for ((throttle, key), taken) in gates.iter().zip(&waits) {
            if *taken == 0 {
                throttle.give(key);
            }
        }
        SecurityLog::event("login_blocked", &[("key", gates[gates.len() - 1].1)]);
        Err(Problem::too_many("Zu viele Versuche. Bitte später erneut versuchen.", wait))
    }
}

struct SecurityHeaders {
    headers: Vec<(HeaderName, HeaderValue)>,
}

impl SecurityHeaders {
    const POLICY: &'static str = "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; manifest-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'";

    fn new(production: bool) -> Self {
        let mut headers = vec![
            (header::CONTENT_SECURITY_POLICY, HeaderValue::from_static(Self::POLICY)),
            (header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff")),
            (header::REFERRER_POLICY, HeaderValue::from_static("strict-origin-when-cross-origin")),
            (HeaderName::from_static("permissions-policy"), HeaderValue::from_static("camera=(), microphone=(), geolocation=(), payment=(), usb=()")),
            (header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY")),
            (HeaderName::from_static("cross-origin-opener-policy"), HeaderValue::from_static("same-origin")),
        ];
        if production {
            headers.push((header::STRICT_TRANSPORT_SECURITY, HeaderValue::from_static("max-age=63072000; includeSubDomains")));
        }
        Self { headers }
    }

    async fn apply(State(guard): State<Arc<SecurityHeaders>>, request: Request, next: Next) -> Response {
        let path = request.uri().path().to_string();
        let api = path.starts_with("/api/");
        let mut response = next.run(request).await;
        if response.status() == StatusCode::INTERNAL_SERVER_ERROR {
            SecurityLog::event("crash", &[("path", &path)]);
        }
        let headers = response.headers_mut();
        for (name, value) in &guard.headers {
            headers.insert(name.clone(), value.clone());
        }
        if api {
            headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        }
        response
    }
}

struct RateLimit {
    throttle: Throttle,
    proxy: bool,
}

impl RateLimit {
    async fn apply(State(limit): State<Arc<RateLimit>>, request: Request, next: Next) -> Response {
        if !request.uri().path().starts_with("/api/") {
            return next.run(request).await;
        }
        let ip = Client::ip(request.headers(), request.extensions().get::<ConnectInfo<SocketAddr>>(), limit.proxy);
        let (wait, first) = limit.throttle.hit(&ip);
        if wait == 0 {
            return next.run(request).await;
        }
        if first {
            SecurityLog::event("rate_limited", &[("ip", &ip), ("path", request.uri().path())]);
        }
        Problem::too_many("Zu viele Anfragen. Bitte kurz warten.", wait).into_response()
    }
}

struct BodyLimit;

impl BodyLimit {
    const DRAIN: usize = 16 * 1024 * 1024;

    async fn apply(request: Request, next: Next) -> Response {
        let declared = request.headers().get(header::CONTENT_LENGTH).and_then(|value| value.to_str().ok()).and_then(|value| value.parse::<usize>().ok());
        match declared {
            Some(length) if length > Settings::BODY_LIMIT => {
                if length <= Self::DRAIN {
                    let mut body = request.into_body();
                    while let Some(Ok(_)) = body.frame().await {}
                }
                Problem::too_large().into_response()
            }
            _ => next.run(request).await,
        }
    }
}

struct CsrfGuard {
    name: &'static str,
    attributes: &'static str,
    proxy: bool,
}

impl CsrfGuard {
    fn new(settings: &Settings) -> Self {
        let attributes = if settings.production { "; Path=/; SameSite=Strict; Secure" } else { "; Path=/; SameSite=Strict" };
        Self { name: settings.csrf_cookie(), attributes, proxy: settings.proxy }
    }

    fn trusted(headers: &HeaderMap, token: Option<&str>) -> bool {
        let Some(token) = token else { return false };
        let sent = headers.get("x-csrf-token").and_then(|v| v.to_str().ok()).unwrap_or("");
        if sent.is_empty() || !Secret::equal(token.as_bytes(), sent.as_bytes()) {
            return false;
        }
        let source = headers.get(header::ORIGIN).or_else(|| headers.get(header::REFERER)).and_then(|v| v.to_str().ok()).unwrap_or("");
        let host = headers.get(header::HOST).and_then(|v| v.to_str().ok()).unwrap_or("");
        !source.is_empty() && !host.is_empty() && Self::authority(source) == host
    }

    fn authority(url: &str) -> &str {
        let rest = url.split_once("://").map_or(url, |(_, rest)| rest);
        rest.split(['/', '?', '#']).next().unwrap_or("")
    }

    async fn apply(State(guard): State<Arc<CsrfGuard>>, request: Request, next: Next) -> Response {
        let token = Cookies::get(request.headers(), guard.name);
        let unsafe_method = matches!(*request.method(), Method::POST | Method::PUT | Method::PATCH | Method::DELETE);
        if unsafe_method && !Self::trusted(request.headers(), token.as_deref()) {
            let ip = Client::ip(request.headers(), request.extensions().get::<ConnectInfo<SocketAddr>>(), guard.proxy);
            SecurityLog::event("csrf", &[("ip", &ip), ("path", request.uri().path())]);
            return Problem::new(StatusCode::FORBIDDEN, "csrf", "Sitzung abgelaufen. Bitte Seite neu laden.").into_response();
        }
        if token.is_some() {
            return next.run(request).await;
        }
        let Some(cookie) = Secret::token().and_then(|value| HeaderValue::from_str(&format!("{}={value}{}", guard.name, guard.attributes)).ok()) else {
            return Problem::internal().into_response();
        };
        let mut response = next.run(request).await;
        response.headers_mut().append(header::SET_COOKIE, cookie);
        response
    }
}

struct Assets {
    html: Bytes,
    etag: HeaderValue,
}

impl Assets {
    const IMMUTABLE: &'static str = "public, max-age=31536000, immutable";

    fn load(static_dir: &Path) -> Result<Self, String> {
        let source = fs::read_to_string(static_dir.join("index.html")).map_err(|e| format!("index.html nicht lesbar: {e}"))?;
        let mut html = String::with_capacity(source.len() + 256);
        let mut rest = source.as_str();
        while let Some(start) = rest.find("=\"/") {
            let (before, after) = rest.split_at(start + 3);
            html.push_str(before);
            let end = after.find('"').unwrap_or(after.len());
            let name = &after[..end];
            if (before.ends_with("href=\"/") || before.ends_with("src=\"/"))
                && let Some(version) = Self::version(static_dir, name)
            {
                let _ = write!(html, "{name}?v={version}");
            } else {
                html.push_str(name);
            }
            rest = &after[end..];
        }
        html.push_str(rest);
        let etag = HeaderValue::from_str(&format!("\"{:016x}\"", Self::digest(html.as_bytes()))).map_err(|e| e.to_string())?;
        Ok(Self { html: Bytes::from(html), etag })
    }

    fn version(static_dir: &Path, name: &str) -> Option<String> {
        if name.is_empty() || name.contains("..") || name.contains(['?', '#']) {
            return None;
        }
        let bytes = fs::read(static_dir.join(name)).ok()?;
        Some(format!("{:012x}", Self::digest(&bytes) & 0xffff_ffff_ffff))
    }

    fn digest(bytes: &[u8]) -> u64 {
        let mut hasher = DefaultHasher::new();
        bytes.hash(&mut hasher);
        hasher.finish()
    }

    fn page(&self, headers: &HeaderMap) -> Response {
        let fresh = headers.get(header::IF_NONE_MATCH).is_some_and(|value| value == self.etag);
        let mut response = if fresh { StatusCode::NOT_MODIFIED.into_response() } else { ([(header::CONTENT_TYPE, "text/html; charset=utf-8")], self.html.clone()).into_response() };
        let target = response.headers_mut();
        target.insert(header::ETAG, self.etag.clone());
        target.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
        response
    }
}

#[derive(Clone)]
struct AppState {
    database: Database,
    auth: Arc<Auth>,
    files: ServeDir,
    index: ServeFile,
    assets: Option<Arc<Assets>>,
}

impl AppState {
    fn serve(&self, route: MethodRouter<AppState>) -> MethodRouter {
        route.with_state(self.clone())
    }
}

struct AuthRoutes {
    state: AppState,
}

impl Part for AuthRoutes {
    type Level = Tier<5>;
    const NAME: &'static str = "AuthRoutes";

    fn commands(&self) -> Vec<Command> {
        let state = &self.state;
        vec![
            Command::new("auth.login", "/auth/login", state.serve(post(Self::login))),
            Command::new("auth.logout", "/auth/logout", state.serve(post(Self::logout))),
            Command::new("auth.me", "/auth/me", state.serve(get(Self::me))),
            Command::new("auth.password", "/auth/password", state.serve(post(Self::password))),
            Command::new("user.list", "/users", state.serve(get(Self::users))),
            Command::new("user.create", "/users", state.serve(post(Self::create))),
            Command::new("user.change", "/users/{id}", state.serve(patch(Self::change))),
        ]
    }
}

impl Interface for AuthRoutes {}

impl AuthRoutes {
    async fn login(State(state): State<AppState>, address: ConnectInfo<SocketAddr>, headers: HeaderMap, payload: Result<Json<Value>, JsonRejection>) -> Result<Response, Problem> {
        let mut input = Input::read(payload)?;
        let email = input.text("email", 254).to_lowercase();
        let password = input.secret("password", 200);
        input.done()?;
        let ip = Client::ip(&headers, Some(&address), state.auth.proxy);
        let pair = format!("{ip}|{email}");
        Auth::brake(&[(&state.auth.pair, &pair), (&state.auth.target, &email), (&state.auth.source, &ip)])?;
        let sql = format!("SELECT {}, a.password FROM account a JOIN tenant t ON t.id = a.tenant_id WHERE a.email = ?1 AND a.active = 1", Account::COLUMNS);
        let lookup = email.clone();
        let found = state.database.run(move |connection| connection.query_row(&sql, [&lookup], |row| Ok((Account::row(row)?, row.get::<_, String>(7)?))).optional()).await?;
        let stored = found.as_ref().map_or_else(|| state.auth.dummy.clone(), |(_, hash)| hash.clone());
        let valid = Passwords::check(password, stored).await;
        let Some((account, _)) = found.filter(|_| valid) else {
            SecurityLog::event("login_failed", &[("ip", &ip)]);
            return Err(Problem::new(StatusCode::UNAUTHORIZED, "login_failed", "E-Mail oder Passwort falsch."));
        };
        state.auth.pair.clear(&pair);
        state.auth.target.give(&email);
        state.auth.source.give(&ip);
        let token = Secret::token().ok_or_else(Problem::internal)?;
        let digest = Secret::digest(&token);
        let id = account.id;
        state
            .database
            .run(move |connection| {
                let transaction = Database::transaction(connection)?;
                Auth::insert(&transaction, id, &digest)?;
                transaction.commit()
            })
            .await?;
        SecurityLog::event("login", &[("account", &id.to_string()), ("ip", &ip)]);
        Ok((AppendHeaders([(header::SET_COOKIE, state.auth.remember(&token)?)]), Json(account.json())).into_response())
    }

    async fn logout(State(state): State<AppState>, headers: HeaderMap) -> Result<Response, Problem> {
        if let Some(token) = Cookies::get(&headers, state.auth.cookie) {
            let digest = Secret::digest(&token);
            state.database.run(move |connection| connection.execute("DELETE FROM session WHERE id = ?1", [digest])).await?;
        }
        Ok((StatusCode::NO_CONTENT, AppendHeaders([(header::SET_COOKIE, state.auth.forget()?)])).into_response())
    }

    async fn me(account: Account) -> Json<Value> {
        Json(account.json())
    }

    async fn password(account: Account, State(state): State<AppState>, payload: Result<Json<Value>, JsonRejection>) -> Result<Response, Problem> {
        let mut input = Input::read(payload)?;
        let current = input.secret("current", 200);
        let password = input.password("password");
        input.done()?;
        let key = format!("password|{}", account.id);
        Auth::brake(&[(&state.auth.pair, &key)])?;
        let id = account.id;
        let stored = state.database.run(move |connection| connection.query_row("SELECT password FROM account WHERE id = ?1", [id], |row| row.get::<_, String>(0))).await?;
        if !Passwords::check(current, stored).await {
            SecurityLog::event("password_failed", &[("account", &id.to_string())]);
            return Err(Problem::validation("current", "Passwort falsch."));
        }
        let hashed = Passwords::make(password).await?;
        let token = Secret::token().ok_or_else(Problem::internal)?;
        let digest = Secret::digest(&token);
        state
            .database
            .run(move |connection| {
                let transaction = Database::transaction(connection)?;
                transaction.execute("UPDATE account SET password = ?1 WHERE id = ?2", params![hashed, id])?;
                transaction.execute("DELETE FROM session WHERE account_id = ?1", [id])?;
                Auth::insert(&transaction, id, &digest)?;
                transaction.commit()
            })
            .await?;
        state.auth.pair.clear(&key);
        SecurityLog::event("password_changed", &[("account", &id.to_string())]);
        Ok((StatusCode::NO_CONTENT, AppendHeaders([(header::SET_COOKIE, state.auth.remember(&token)?)])).into_response())
    }

    async fn users(Admin(admin): Admin, State(state): State<AppState>) -> Result<Json<Value>, Problem> {
        let sql = format!("SELECT {} FROM account a JOIN tenant t ON t.id = a.tenant_id WHERE a.tenant_id = ?1 ORDER BY a.name, a.email", Account::COLUMNS);
        let tenant = admin.tenant_id;
        let accounts = state
            .database
            .run(move |connection| {
                let mut statement = connection.prepare(&sql)?;
                let rows = statement.query_map([tenant], Account::row)?;
                rows.collect::<rusqlite::Result<Vec<Account>>>()
            })
            .await?;
        Ok(Json(Value::Array(accounts.iter().map(Account::json).collect())))
    }

    async fn create(Admin(admin): Admin, State(state): State<AppState>, payload: Result<Json<Value>, JsonRejection>) -> Result<(StatusCode, Json<Value>), Problem> {
        let mut input = Input::read(payload)?;
        let email = input.email("email");
        let name = input.text("name", 120);
        let role = input.choice("role", Input::ROLES);
        let password = input.password("password");
        input.done()?;
        let hashed = Passwords::make(password).await?;
        let tenant = admin.tenant_id;
        let account = state
            .database
            .run(move |connection| {
                let transaction = Database::transaction(connection)?;
                transaction.execute("INSERT INTO account (tenant_id, email, name, role, password) VALUES (?1, ?2, ?3, ?4, ?5)", params![tenant, email, name, role, hashed])?;
                let account = Account::find(&transaction, tenant, transaction.last_insert_rowid())?;
                transaction.commit()?;
                Ok(account)
            })
            .await?
            .ok_or_else(Problem::internal)?;
        SecurityLog::event("user_created", &[("account", &account.id.to_string()), ("by", &admin.id.to_string())]);
        Ok((StatusCode::CREATED, Json(account.json())))
    }

    async fn change(Admin(admin): Admin, State(state): State<AppState>, UrlPath(id): UrlPath<String>, payload: Result<Json<Value>, JsonRejection>) -> Result<Json<Value>, Problem> {
        let mut input = Input::read(payload)?;
        let name = input.maybe("name", |input| input.text("name", 120));
        let role = input.maybe("role", |input| input.choice("role", Input::ROLES));
        let active = input.flag("active");
        let password = input.maybe("password", |input| input.password("password"));
        input.done()?;
        let target = Input::id(&id);
        if target == admin.id && (active == Some(false) || role.as_deref() == Some("user")) {
            return Err(Problem::new(StatusCode::CONFLICT, "self", "Das eigene Konto kann nicht gesperrt oder herabgestuft werden."));
        }
        let hashed = match password {
            Some(password) => Some(Passwords::make(password).await?),
            None => None,
        };
        let tenant = admin.tenant_id;
        let account = state
            .database
            .run(move |connection| {
                let transaction = Database::transaction(connection)?;
                if Account::find(&transaction, tenant, target)?.is_none() {
                    return Ok(None);
                }
                let changes: [(&str, Option<SqlValue>); 4] =
                    [("name", name.map(Into::into)), ("role", role.map(Into::into)), ("active", active.map(|value| i64::from(value).into())), ("password", hashed.clone().map(Into::into))];
                for (column, value) in changes {
                    if let Some(value) = value {
                        transaction.execute(&format!("UPDATE account SET {column} = ?1 WHERE id = ?2 AND tenant_id = ?3"), params![value, target, tenant])?;
                    }
                }
                if active == Some(false) || hashed.is_some() {
                    transaction.execute("DELETE FROM session WHERE account_id = ?1", [target])?;
                }
                let account = Account::find(&transaction, tenant, target)?;
                transaction.commit()?;
                Ok(account)
            })
            .await?
            .ok_or_else(Problem::not_found)?;
        SecurityLog::event("user_changed", &[("account", &target.to_string()), ("by", &admin.id.to_string())]);
        Ok(Json(account.json()))
    }
}

struct ResourceRoutes {
    state: AppState,
}

impl Part for ResourceRoutes {
    type Level = Tier<5>;
    const NAME: &'static str = "ResourceRoutes";

    fn commands(&self) -> Vec<Command> {
        let state = &self.state;
        let mut commands = vec![Command::new("system.schema", "/schema", state.serve(get(Self::schema)))];
        for resource in Resources::ALL {
            let (name, path) = (resource.name, format!("/{}", resource.name));
            let item = format!("{path}/{{id}}");
            commands.extend([
                Command::new(
                    format!("{name}.list"),
                    path.clone(),
                    state.serve(get(move |account: Account, State(state): State<AppState>, Query(query): Query<HashMap<String, String>>| Self::list(resource, account, state, query))),
                ),
                Command::new(
                    format!("{name}.create"),
                    path,
                    state.serve(post(move |account: Account, State(state): State<AppState>, payload: Result<Json<Value>, JsonRejection>| Self::create(resource, account, state, payload))),
                ),
                Command::new(
                    format!("{name}.read"),
                    item.clone(),
                    state.serve(get(move |account: Account, State(state): State<AppState>, UrlPath(id): UrlPath<String>| Self::one(resource, account, state, id))),
                ),
                Command::new(
                    format!("{name}.change"),
                    item.clone(),
                    state.serve(patch(move |account: Account, State(state): State<AppState>, UrlPath(id): UrlPath<String>, payload: Result<Json<Value>, JsonRejection>| {
                        Self::change(resource, account, state, id, payload)
                    })),
                ),
                Command::new(
                    format!("{name}.remove"),
                    item,
                    state.serve(delete(move |account: Account, State(state): State<AppState>, UrlPath(id): UrlPath<String>| Self::remove(resource, account, state, id))),
                ),
            ]);
        }
        commands
    }
}

impl Interface for ResourceRoutes {}

impl ResourceRoutes {
    const LIMIT: i64 = 50;
    const LARGEST: i64 = 200;

    async fn schema(_account: Account) -> Json<Value> {
        Json(json!({ "resources": Resources::ALL.iter().map(Resource::json).collect::<Vec<_>>() }))
    }

    fn search(resource: &Resource, query: &str) -> (String, Vec<SqlValue>) {
        let text: String = query.trim().chars().take(100).collect();
        let columns: Vec<String> = resource.fields.iter().filter(|field| field.length().is_some()).map(|field| format!("\"{}\"", field.name)).collect();
        if text.is_empty() || columns.is_empty() {
            return (String::new(), Vec::new());
        }
        let pattern = format!("%{}%", text.replace('\\', "\\\\").replace('%', "\\%").replace('_', "\\_"));
        let filter = columns.iter().map(|column| format!("{column} LIKE ? ESCAPE '\\'")).collect::<Vec<_>>().join(" OR ");
        (format!(" AND ({filter})"), vec![SqlValue::Text(pattern); columns.len()])
    }

    async fn list(resource: &'static Resource, account: Account, state: AppState, query: HashMap<String, String>) -> Result<Json<Value>, Problem> {
        let get = |key: &str| query.get(key).map_or("", String::as_str);
        let sort = if get("sort") == "id" || resource.fields.iter().any(|field| field.name == get("sort")) { get("sort") } else { resource.fields[0].name };
        let order = if get("order") == "desc" { "DESC" } else { "ASC" };
        let limit = match Input::id(get("limit")) {
            0 => Self::LIMIT,
            value => value.min(Self::LARGEST),
        };
        let offset = Input::id(get("offset"));
        let (filter, mut values) = Self::search(resource, get("q"));
        values.insert(0, SqlValue::Integer(account.tenant_id));
        let count = format!("SELECT COUNT(*) FROM \"{}\" WHERE tenant_id = ?{filter}", resource.name);
        let select = format!("SELECT id, {} FROM \"{}\" WHERE tenant_id = ?{filter} ORDER BY \"{sort}\" {order}, id {order} LIMIT ? OFFSET ?", resource.columns(), resource.name);
        let (items, total) = state
            .database
            .run(move |connection| {
                let total: i64 = connection.query_row(&count, rusqlite::params_from_iter(values.iter()), |row| row.get(0))?;
                values.extend([SqlValue::Integer(limit), SqlValue::Integer(offset)]);
                let mut statement = connection.prepare(&select)?;
                let rows = statement.query_map(rusqlite::params_from_iter(values.iter()), |row| resource.item(row))?;
                Ok((rows.collect::<rusqlite::Result<Vec<Value>>>()?, total))
            })
            .await?;
        Ok(Json(json!({ "items": items, "total": total })))
    }

    async fn one(resource: &'static Resource, account: Account, state: AppState, id: String) -> Result<Json<Value>, Problem> {
        let (id, tenant) = (Input::id(&id), account.tenant_id);
        state.database.run(move |connection| resource.find(connection, id, tenant)).await?.map(Json).ok_or_else(Problem::not_found)
    }

    async fn create(resource: &'static Resource, account: Account, state: AppState, payload: Result<Json<Value>, JsonRejection>) -> Result<(StatusCode, Json<Value>), Problem> {
        let mut input = Input::read(payload)?;
        let values = input.values(resource, false);
        input.done()?;
        let tenant = account.tenant_id;
        let sql = format!("INSERT INTO \"{}\" (tenant_id, {}) VALUES (?{})", resource.name, resource.columns(), ", ?".repeat(values.len()));
        let item = state
            .database
            .run(move |connection| {
                let transaction = Database::transaction(connection)?;
                let params = std::iter::once(SqlValue::Integer(tenant)).chain(values.into_iter().map(|(_, value)| value));
                transaction.execute(&sql, rusqlite::params_from_iter(params))?;
                let item = resource.find(&transaction, transaction.last_insert_rowid(), tenant)?;
                transaction.commit()?;
                Ok(item)
            })
            .await?
            .ok_or_else(Problem::internal)?;
        Ok((StatusCode::CREATED, Json(item)))
    }

    async fn change(resource: &'static Resource, account: Account, state: AppState, id: String, payload: Result<Json<Value>, JsonRejection>) -> Result<Json<Value>, Problem> {
        let mut input = Input::read(payload)?;
        let values = input.values(resource, true);
        input.done()?;
        let (target, tenant) = (Input::id(&id), account.tenant_id);
        let assignments = values.iter().map(|(name, _)| format!("\"{name}\" = ?")).collect::<Vec<_>>().join(", ");
        let sql = format!("UPDATE \"{}\" SET {assignments} WHERE id = ? AND tenant_id = ?", resource.name);
        state
            .database
            .run(move |connection| {
                let transaction = Database::transaction(connection)?;
                if resource.find(&transaction, target, tenant)?.is_none() {
                    return Ok(None);
                }
                if !values.is_empty() {
                    let params = values.into_iter().map(|(_, value)| value).chain([SqlValue::Integer(target), SqlValue::Integer(tenant)]);
                    transaction.execute(&sql, rusqlite::params_from_iter(params))?;
                }
                let item = resource.find(&transaction, target, tenant)?;
                transaction.commit()?;
                Ok(item)
            })
            .await?
            .map(Json)
            .ok_or_else(Problem::not_found)
    }

    async fn remove(resource: &'static Resource, account: Account, state: AppState, id: String) -> Result<StatusCode, Problem> {
        let (target, tenant) = (Input::id(&id), account.tenant_id);
        let sql = format!("DELETE FROM \"{}\" WHERE id = ?1 AND tenant_id = ?2", resource.name);
        match state.database.run(move |connection| connection.execute(&sql, [target, tenant])).await? {
            0 => Err(Problem::not_found()),
            _ => Ok(StatusCode::NO_CONTENT),
        }
    }
}

struct Routes {
    state: AppState,
}

impl Part for Routes {
    type Level = Tier<5>;
    const NAME: &'static str = "Routes";

    fn commands(&self) -> Vec<Command> {
        vec![Command::new("system.health", "/health", self.state.serve(get(Self::health))), Command::new("system.echo", "/echo", self.state.serve(post(Self::echo)))]
    }
}

impl Interface for Routes {}

impl Routes {
    fn register(state: &AppState) -> Result<Vec<Command>, String> {
        let routes = Routes { state: state.clone() };
        let auth = AuthRoutes { state: state.clone() };
        let resources = ResourceRoutes { state: state.clone() };
        let commands: Vec<Command> = [routes.commands(), auth.commands(), resources.commands()].into_iter().flatten().collect();
        let mut problems: Vec<String> = commands.iter().flat_map(|command| command.broken().into_iter().map(move |text| format!("{}: {text}", command.name))).collect();
        if commands.iter().enumerate().any(|(index, command)| commands[..index].iter().any(|other| other.name == command.name)) {
            problems.push("Befehlsnamen müssen eindeutig sein".into());
        }
        if problems.is_empty() {
            return Ok(commands);
        }
        Err(format!("Befehlsregister ungültig: {}.", problems.join("; ")))
    }

    fn build(state: AppState) -> Result<Router, String> {
        let mut api = Router::new();
        for command in Self::register(&state)? {
            api = api.route(&command.path, command.route);
        }
        let api = api.route("/{*rest}", any(Self::missing)).method_not_allowed_fallback(Self::not_allowed);
        Ok(Router::new().route("/favicon.ico", get(Self::favicon)).fallback(Self::files).with_state(state).nest("/api", api))
    }

    async fn health(State(state): State<AppState>) -> Result<Json<Value>, Problem> {
        if state.database.healthy().await {
            Ok(Json(json!({ "status": "ok", "database": "ok" })))
        } else {
            Err(Problem::new(StatusCode::SERVICE_UNAVAILABLE, "database", "Datenbank nicht erreichbar."))
        }
    }

    async fn echo(payload: Result<Json<Value>, JsonRejection>) -> Result<Json<Value>, Problem> {
        let mut input = Input::read(payload)?;
        let text = input.text("text", 200);
        input.done()?;
        Ok(Json(json!({ "text": text })))
    }

    async fn missing() -> Problem {
        Problem::not_found()
    }

    async fn not_allowed() -> Problem {
        Problem::new(StatusCode::METHOD_NOT_ALLOWED, "method_not_allowed", "Diese Aktion ist hier nicht erlaubt.")
    }

    async fn favicon() -> Redirect {
        Redirect::permanent("/favicon.svg")
    }

    async fn files(State(state): State<AppState>, request: Request) -> Response {
        if !matches!(*request.method(), Method::GET | Method::HEAD) {
            return Self::not_allowed().await.into_response();
        }
        let path = request.uri().path();
        let page = !path.rsplit('/').next().unwrap_or("").contains('.');
        let api = path == "/api" || path.starts_with("/api/");
        let versioned = request.uri().query().is_some_and(|query| query.split('&').any(|pair| pair.split('=').next() == Some("v")));
        let headers = if page { request.headers().clone() } else { HeaderMap::new() };
        if let Some(assets) = &state.assets
            && (path == "/" || path == "/index.html")
        {
            return assets.page(&headers);
        }
        let Ok(response) = state.files.oneshot(request).await;
        if response.status() == StatusCode::NOT_FOUND {
            if !page || api {
                return Problem::not_found().into_response();
            }
            if let Some(assets) = &state.assets {
                return assets.page(&headers);
            }
            let mut index = Request::new(Body::empty());
            *index.headers_mut() = headers;
            let Ok(found) = state.index.oneshot(index).await;
            return Self::cached(found.map(Body::new), false);
        }
        Self::cached(response.map(Body::new), versioned && state.assets.is_some())
    }

    fn cached(mut response: Response, immutable: bool) -> Response {
        let value = if immutable { Assets::IMMUTABLE } else { "no-cache" };
        response.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static(value));
        response
    }
}

struct AdminCommand;

impl AdminCommand {
    const USAGE: &'static str = "Aufruf: cargo run -- admin <E-Mail> [Mandant] [Name]";

    fn run(args: &[String]) -> Result<String, String> {
        if args.is_empty() || args.len() > 3 {
            return Err(Self::USAGE.into());
        }
        let mut input = Input { body: Map::from_iter([("email".to_string(), Value::String(args[0].clone()))]), fields: BTreeMap::new() };
        let email = input.email("email");
        if let Some(message) = input.fields.into_values().next() {
            return Err(message);
        }
        let tenant = args.get(1).map(|value| value.trim()).filter(|value| !value.is_empty()).unwrap_or("Standard").to_string();
        let name = args.get(2).map(|value| value.trim().to_string()).filter(|value| !value.is_empty()).unwrap_or_else(|| email.split('@').next().unwrap_or(&email).to_string());
        let password = Self::secret()?;
        if password.chars().count() < Passwords::MINIMUM {
            return Err(format!("Mindestens {} Zeichen.", Passwords::MINIMUM));
        }
        let database = Database { path: Settings::from_env()?.database };
        database.migrate()?;
        let hashed = Passwords::hash(&password).ok_or("Passwort-Verfahren nicht verfügbar.")?;
        let failed = |e: rusqlite::Error| format!("Datenbankfehler: {e}");
        let connection = database.connect().map_err(failed)?;
        let transaction = Database::transaction(&connection).map_err(failed)?;
        if transaction.query_row("SELECT 1 FROM account WHERE email = ?1", [&email], |_| Ok(())).optional().map_err(failed)?.is_some() {
            return Err(format!("Konto existiert bereits: {email}"));
        }
        transaction.execute("INSERT OR IGNORE INTO tenant (name) VALUES (?1)", [&tenant]).map_err(failed)?;
        let tenant_id: i64 = transaction.query_row("SELECT id FROM tenant WHERE name = ?1", [&tenant], |row| row.get(0)).map_err(failed)?;
        transaction.execute("INSERT INTO account (tenant_id, email, name, role, password) VALUES (?1, ?2, ?3, 'admin', ?4)", params![tenant_id, email, name, hashed]).map_err(failed)?;
        transaction.commit().map_err(failed)?;
        Ok(format!("Admin angelegt: {email} (Mandant {tenant})"))
    }

    fn secret() -> Result<String, String> {
        if !io::stdin().is_terminal() {
            let mut line = String::new();
            io::stdin().lock().read_line(&mut line).map_err(|e| e.to_string())?;
            return Ok(line.trim_end_matches(['\r', '\n']).to_string());
        }
        let first = rpassword::prompt_password(format!("Passwort (mindestens {} Zeichen): ", Passwords::MINIMUM)).map_err(|e| e.to_string())?;
        let second = rpassword::prompt_password("Passwort wiederholen: ").map_err(|e| e.to_string())?;
        if first != second {
            return Err("Die Passwörter stimmen nicht überein.".into());
        }
        Ok(first)
    }
}

struct EinstellungenBefehl;

impl EinstellungenBefehl {
    const USAGE: &'static str = "Aufruf: werft einstellungen [Datei]";

    fn run(args: &[String]) -> Result<String, String> {
        let einstellungen = match args {
            [] => Einstellungen::laden(),
            [datei] => Einstellungen::lesen(Path::new(datei)),
            _ => return Err(Self::USAGE.into()),
        };
        Ok(JsonSchreiber::DATEI.text(&einstellungen.json()))
    }
}

struct BriefeBefehl;

impl BriefeBefehl {
    const USAGE: &'static str = "Aufruf: werft briefe <Ordner>";

    fn run(args: &[String]) -> Result<String, String> {
        let [ordner] = args else { return Err(Self::USAGE.into()) };
        let briefe = Briefkasten::neu(ordner).briefe().map_err(|fehler| format!("Ordner nicht lesbar ({ordner}): {fehler}"))?;
        if briefe.is_empty() {
            return Ok(format!("Keine Briefe in {ordner}"));
        }
        Ok(briefe.iter().map(Brief::zeile).collect::<Vec<_>>().join("\n"))
    }
}

struct StandardBefehl;

impl StandardBefehl {
    const USAGE: &'static str = "Aufruf: werft standard";

    fn run(args: &[String], aus: &mut dyn io::Write) -> Result<i32, String> {
        if !args.is_empty() {
            return Err(Self::USAGE.into());
        }
        let ordner = env::current_dir().map_err(|fehler| format!("Arbeitsordner nicht lesbar: {fehler}"))?;
        Standardpruefung::neu().ausfuehren(&ordner, aus).map_err(|fehler| format!("Prüfung in {} abgebrochen: {fehler}", ordner.display()))
    }
}

struct TresorBefehl;

impl TresorBefehl {
    const EINLAGERN: &'static str = "Aufruf: werft tresor";
    const BESTAND: &'static str = "Aufruf: werft tresor-bestand";

    fn einlagern(args: &[String], _: &mut dyn io::Write) -> Result<i32, String> {
        if !args.is_empty() {
            return Err(Self::EINLAGERN.into());
        }
        Ok(Tresor::neu().einlagern())
    }

    fn bestand(args: &[String], _: &mut dyn io::Write) -> Result<i32, String> {
        if !args.is_empty() {
            return Err(Self::BESTAND.into());
        }
        Ok(Tresor::neu().bestand())
    }
}

struct ConsoleBefehl;

impl ConsoleBefehl {
    const USAGE: &'static str = "Aufruf: werft console";
    const SCHLUESSEL: &'static str = "admin-key";

    fn run(args: &[String], _: &mut dyn io::Write) -> Result<i32, String> {
        if !args.is_empty() {
            return Err(Self::USAGE.into());
        }
        Self::abfragen(Path::new("/"), Console::neu)
    }

    fn abfragen<A: Anfrage>(wurzel: &Path, console: impl FnOnce(&str) -> Console<A>) -> Result<i32, String> {
        let datei = wurzel.join(Ort::TRESOR.trim_start_matches('/')).join(Self::SCHLUESSEL);
        match fs::read_to_string(&datei) {
            Ok(schluessel) => console(schluessel.trim_matches(Projektliste::leer)).abfragen(),
            Err(fehler) => {
                Self::log("uebersprungen", &[("wo", &datei.to_string_lossy()), ("ergebnis", &format!("kein Admin-Schlüssel im Tresor, Console-Abfrage übersprungen ({fehler})"))]);
                Ok(0)
            }
        }
    }
}

struct StartpaketBefehl;

impl StartpaketBefehl {
    const USAGE: &'static str = "Aufruf: werft startpaket (im Ordner des Startpakets)";

    fn run(args: &[String], aus: &mut dyn io::Write) -> Result<i32, String> {
        if !args.is_empty() {
            return Err(Self::USAGE.into());
        }
        let quelle = env::current_dir().map_err(|fehler| format!("Arbeitsordner nicht lesbar: {fehler}"))?;
        Startpaket::neu(quelle).einrichten(aus)
    }
}

struct VorschauBefehl;

impl VorschauBefehl {
    const ALLE: &'static str = "Aufruf: werft vorschau";
    const ZEIGEN: &'static str = "Aufruf: werft zeigen <Projekt>";
    const KEINE: i32 = 2;

    fn alle(args: &[String], _: &mut dyn io::Write) -> Result<i32, String> {
        if !args.is_empty() {
            return Err(Self::ALLE.into());
        }
        Ok(Vorschau::neu().alle())
    }

    fn zeigen(args: &[String], aus: &mut dyn io::Write) -> Result<i32, String> {
        let kennung = match args {
            [] => "",
            [kennung] => kennung.as_str(),
            _ => return Err(Self::ZEIGEN.into()),
        };
        match Vorschau::neu().zeigen(kennung) {
            Ok(befehl) => Err(befehl.ersetzen().to_string()),
            Err(grund) => {
                writeln!(aus, "{grund}").map_err(|fehler| format!("Ausgabe nicht möglich: {fehler}"))?;
                Ok(Self::KEINE)
            }
        }
    }
}

struct FreigabeBefehl;

impl FreigabeBefehl {
    const USAGE: &'static str = "Aufruf: werft freigabe";

    fn run(args: &[String], _: &mut dyn io::Write) -> Result<i32, String> {
        if !args.is_empty() {
            return Err(Self::USAGE.into());
        }
        Ok(Freigabe::neu().alle())
    }
}

struct AktualisierungBefehl;

impl AktualisierungBefehl {
    const AKTUALISIEREN: &'static str = "Aufruf: werft aktualisieren";
    const INSTALLIEREN: &'static str = "Aufruf: werft installieren [--pruefen]";

    fn aktualisieren(args: &[String], _: &mut dyn io::Write) -> Result<i32, String> {
        if !args.is_empty() {
            return Err(Self::AKTUALISIEREN.into());
        }
        Ok(Aktualisierung::neu().alle())
    }

    fn installieren(args: &[String], aus: &mut dyn io::Write) -> Result<i32, String> {
        let nur_pruefen = match args {
            [] => false,
            [schalter] if schalter == "--pruefen" => true,
            _ => return Err(Self::INSTALLIEREN.into()),
        };
        Einrichtung::neu().ausfuehren(nur_pruefen, aus)
    }
}

parts!(Interface = 5: Admin, Auth, SecurityHeaders, RateLimit, BodyLimit, CsrfGuard, Assets, AppState, AdminCommand, EinstellungenBefehl, BriefeBefehl, StandardBefehl, TresorBefehl, ConsoleBefehl, StartpaketBefehl, VorschauBefehl, FreigabeBefehl, AktualisierungBefehl);

struct Server;

impl Server {
    async fn run() -> Result<(), String> {
        let settings = Settings::from_env()?;
        Resources::check()?;
        let database = Database { path: settings.database.clone() };
        database.migrate()?;
        let assets = if settings.production { Some(Arc::new(Assets::load(&settings.static_dir)?)) } else { None };
        let state = AppState { database, auth: Arc::new(Auth::new(&settings)?), files: ServeDir::new(&settings.static_dir), index: ServeFile::new(settings.static_dir.join("index.html")), assets };
        let limit = RateLimit { throttle: Throttle::new(settings.rate, 60), proxy: settings.proxy };
        let app = Routes::build(state)?
            .layer(DefaultBodyLimit::max(Settings::BODY_LIMIT))
            .layer(CompressionLayer::new().compress_when(DefaultPredicate::new().and(SizeAbove::new(1024))))
            .layer(CatchPanicLayer::custom(Self::crashed))
            .layer(middleware::from_fn(BodyLimit::apply))
            .layer(middleware::from_fn_with_state(Arc::new(CsrfGuard::new(&settings)), CsrfGuard::apply))
            .layer(middleware::from_fn_with_state(Arc::new(limit), RateLimit::apply))
            .layer(middleware::from_fn_with_state(Arc::new(SecurityHeaders::new(settings.production)), SecurityHeaders::apply));
        let address = format!("{}:{}", settings.host, settings.port);
        let listener = tokio::net::TcpListener::bind(&address).await.map_err(|e| format!("Adresse nicht verfügbar ({address}): {e}"))?;
        println!("Server läuft: http://{address}");
        axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>()).with_graceful_shutdown(Self::shutdown()).await.map_err(|e| format!("Server beendet mit Fehler: {e}"))
    }

    fn crashed(_: Box<dyn Any + Send + 'static>) -> Response {
        Problem::internal().into_response()
    }

    async fn shutdown() {
        let terminate = async {
            match signal(SignalKind::terminate()) {
                Ok(mut stream) => {
                    stream.recv().await;
                }
                Err(_) => std::future::pending::<()>().await,
            }
        };
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = terminate => {}
        }
    }
}

parts!(Control = 6: Server);

type Aufruf = fn(&[String], &mut dyn io::Write) -> Result<i32, String>;

struct Werft;

impl Part for Werft {
    type Level = Tier<6>;
    const NAME: &'static str = "Werft";
    const RULES: &'static [Rule<Self>] = &[
        Rule { text: "Jeder Unterbefehl heißt werft.<verb> nach bereich.verb", holds: |_| Werft::REGISTER.iter().all(|(name, _)| name.starts_with(Werft::BEREICH) && Command::named(name)) },
        Rule {
            text: "Jeder Unterbefehl ist einmalig",
            holds: |_| Werft::REGISTER.iter().enumerate().all(|(stelle, (name, _))| Werft::REGISTER.iter().skip(stelle + 1).all(|(anderer, _)| anderer != name)),
        },
    ];
}

impl Control for Werft {}

impl Werft {
    const BEREICH: &'static str = "werft.";
    const REGISTER: &'static [(&'static str, Aufruf)] = &[
        ("werft.admin", |args, aus| Werft::melden(AdminCommand::run(args), aus)),
        ("werft.einstellungen", |args, aus| Werft::melden(EinstellungenBefehl::run(args), aus)),
        ("werft.briefe", |args, aus| Werft::melden(BriefeBefehl::run(args), aus)),
        ("werft.standard", StandardBefehl::run),
        ("werft.tresor", TresorBefehl::einlagern),
        ("werft.tresorbestand", TresorBefehl::bestand),
        ("werft.console", ConsoleBefehl::run),
        ("werft.startpaket", StartpaketBefehl::run),
        ("werft.vorschau", VorschauBefehl::alle),
        ("werft.zeigen", VorschauBefehl::zeigen),
        ("werft.freigabe", FreigabeBefehl::run),
        ("werft.aktualisieren", AktualisierungBefehl::aktualisieren),
        ("werft.installieren", AktualisierungBefehl::installieren),
    ];
    const SCHREIBWEISEN: &'static [(&'static str, &'static str)] = &[("tresor-bestand", "tresorbestand")];

    fn melden(ergebnis: Result<String, String>, aus: &mut dyn io::Write) -> Result<i32, String> {
        writeln!(aus, "{}", ergebnis?).map_err(|fehler| format!("Ausgabe nicht möglich: {fehler}"))?;
        Ok(0)
    }

    fn suchen(verb: &str) -> Option<Aufruf> {
        let verb = Self::SCHREIBWEISEN.iter().find(|(schreibweise, _)| *schreibweise == verb).map_or(verb, |(_, name)| *name);
        Self::REGISTER.iter().find(|(name, _)| name.strip_prefix(Self::BEREICH) == Some(verb)).map(|(_, aufruf)| *aufruf)
    }

    fn ausfuehren(args: &[String], aus: &mut dyn io::Write) -> Option<Result<i32, String>> {
        let (verb, rest) = args.split_first()?;
        let aufruf = Self::suchen(verb)?;
        let gebrochen = Werft.broken();
        if !gebrochen.is_empty() {
            return Some(Err(gebrochen.join("; ")));
        }
        let beginn = Instant::now();
        let ergebnis = aufruf(rest, aus);
        let wo = env::current_dir().map_or_else(|_| "?".to_string(), |ordner| ordner.to_string_lossy().into_owned());
        let bericht = match &ergebnis {
            Ok(code) => format!("Code {code}"),
            Err(fehler) => fehler.clone(),
        };
        Self::log(&format!("{}{verb}", Self::BEREICH), &[("wo", &wo), ("dauer", &format!("{:.1} s", beginn.elapsed().as_secs_f64())), ("ergebnis", &bericht)]);
        Some(ergebnis)
    }
}

#[tokio::main]
async fn main() {
    Log::starten();
    let args: Vec<String> = env::args().skip(1).collect();
    let befehl = Werft::ausfuehren(&args, &mut io::stdout().lock());
    let result = match befehl {
        Some(ergebnis) => ergebnis,
        None => Server::run().await.map(|()| 0),
    };
    match result {
        Ok(0) => {}
        Ok(code) => std::process::exit(code),
        Err(message) => {
            eprintln!("{message}");
            std::process::exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    mod fundament {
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
            Ort, Part, Prozess, Prozesse, Secret, Sprache, Tier, Uhr,
        };

        use super::Netzattrappe;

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
            for name in ["auth.login", "projekt_2.lesen", "a.b"] {
                assert!(Command::named(name), "{name}");
            }
            for name in ["", ".", "auth", "auth.", ".login", "Auth.login", "auth.Login", "2auth.login", "auth.log-in", "auth.login.neu", "auth.lögin"] {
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

        #[test]
        fn einstellungen_mischen_ueber_die_standardwerte_wie_python() {
            assert_eq!(ausgabe(&Einstellungen::standard()), STANDARD_PYTHON);
            assert!(Einstellungen::standard().broken().is_empty());
            assert_eq!(Einstellungen::RULES.iter().map(|regel| regel.text).collect::<Vec<_>>(), ["Die Adresse ist eine IP-Adresse", "Die Netze sind gültige Netze"]);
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
        fn einstellungen_befehl_gibt_die_gelesenen_einstellungen_aus() {
            let beispiel = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/beispiele/einstellungen.json");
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

        pub(super) fn mitschreiben<T>(arbeit: impl FnOnce() -> T) -> (T, String) {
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
    }

    const BEISPIELE: [(&str, &[u8]); 5] = [
        ("zustand.json", include_bytes!("../tests/beispiele/zustand.json")),
        ("briefe/20261209-061605-4242-123456.json", include_bytes!("../tests/beispiele/briefe/20261209-061605-4242-123456.json")),
        ("projekte.json", include_bytes!("../tests/beispiele/projekte.json")),
        ("ki-kasse.json", include_bytes!("../tests/beispiele/ki-kasse.json")),
        ("einstellungen.json", include_bytes!("../tests/beispiele/einstellungen.json")),
    ];

    const TAGEBUCH: &[u8] = include_bytes!("../tests/beispiele/tagebuch.jsonl");

    fn ordner(name: &str) -> std::path::PathBuf {
        let ordner = std::env::temp_dir().join(format!("werft-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&ordner);
        std::fs::create_dir_all(&ordner).expect("Ordner");
        ordner
    }

    struct Netzattrappe {
        antworten: std::sync::Mutex<std::collections::VecDeque<Result<crate::Antwort, crate::Netzfehler>>>,
        gesuche: std::sync::Mutex<Vec<crate::Gesuch>>,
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
        fn mit(antworten: Vec<Result<crate::Antwort, crate::Netzfehler>>) -> Self {
            Self { antworten: std::sync::Mutex::new(antworten.into()), gesuche: std::sync::Mutex::new(Vec::new()) }
        }

        fn antwort(code: u16, inhalt: &[u8]) -> Result<crate::Antwort, crate::Netzfehler> {
            Ok(crate::Antwort { code, inhalt: inhalt.to_vec() })
        }

        fn gesuche(&self) -> Vec<crate::Gesuch> {
            self.gesuche.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone()
        }
    }

    type Kifrage = (String, String, String, String);

    struct Kiattrappe {
        antworten: std::sync::Mutex<std::collections::VecDeque<crate::KiAntwort>>,
        fragen: std::sync::Mutex<Vec<Kifrage>>,
    }

    impl crate::Part for Kiattrappe {
        type Level = crate::Tier<1>;
        const NAME: &'static str = "Kiattrappe";
    }

    impl crate::Foundation for Kiattrappe {}

    impl crate::Ki for Kiattrappe {
        fn fragen(&self, frage: &crate::KiFrage, schluessel: &str) -> crate::KiAntwort {
            self.fragen.lock().unwrap_or_else(std::sync::PoisonError::into_inner).push((frage.modell.to_owned(), frage.runden.clone(), frage.auftrag.clone(), schluessel.to_owned()));
            self.antworten.lock().unwrap_or_else(std::sync::PoisonError::into_inner).pop_front().unwrap_or_else(|| crate::KiAntwort::gescheitert("keine Antwort vorbereitet".into()))
        }
    }

    impl Kiattrappe {
        fn mit(antworten: &[(&str, f64)]) -> Self {
            let antworten = antworten.iter().map(|(text, kosten)| crate::KiAntwort { text: (*text).to_owned(), kosten: *kosten, gescheitert: false, limit: None }).collect();
            Self { antworten: std::sync::Mutex::new(antworten), fragen: std::sync::Mutex::new(Vec::new()) }
        }

        fn fragen(&self) -> Vec<Kifrage> {
            self.fragen.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone()
        }
    }

    mod speicher {
        use std::{
            env, fs,
            os::unix::fs::PermissionsExt,
            path::Path,
            sync::atomic::{AtomicBool, Ordering},
            time::Duration,
        };

        use super::{BEISPIELE, Netzattrappe, TAGEBUCH, ordner};
        use crate::{Brief, BriefeBefehl, Briefkasten, Crates, Https, JsonLeser, JsonSchreiber, JsonWert, KiKasse, Netzfehler, Ort, Paket, Part, Projektliste, Tagebuch, Uhr, Zustand};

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
            assert_eq!(eintraege(&ordner), ["zustand.json"], "keine Zwischendatei bleibt liegen");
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
            let mut ohne_ordner = Zustand::oeffnen(&ordner.join("fehlt").join("zustand.json"));
            assert!(ohne_ordner.setzen("a", JsonWert::Nichts).is_err());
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
            assert_eq!(eintraege(&ordner), ["zustand.json"]);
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
            Projektliste { datei: std::path::PathBuf::new(), daten: JsonLeser::lesen(PROJEKTE).expect("Projektliste") }
        }

        fn konten(kasse: &JsonWert) -> Vec<String> {
            match kasse.feld("konten") {
                Some(JsonWert::Tafel(paare)) => paare.iter().map(|(name, _)| name.clone()).collect(),
                anders => panic!("Konten fehlen: {anders:?}"),
            }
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
                    r#"{"teilung": "woche", "budget": 25.0, "monat": 5.14, "heute": 2.69, "tagesgeld": 0.98, "woche": 4.39, "wochengeld": 6.79, "rest": 19.86, "resttage": 23, "datum": "2026-12-09", "monatstage": 31, "wochentage": 7, "wochenrest": 25}"#,
                ),
                (
                    "chat",
                    MITTWOCH,
                    r#"{"teilung": "tag", "budget": 10.0, "monat": 9.5, "heute": 9.5, "tagesgeld": 0.43, "woche": 9.5, "wochengeld": 2.8, "rest": 0.5, "resttage": 23, "datum": "2026-12-09", "monatstage": 31, "wochentage": 7, "wochenrest": 25}"#,
                ),
                (
                    "ölmühle",
                    MITTWOCH,
                    r#"{"teilung": "tag", "budget": 0.0, "monat": 0.0, "heute": 0.0, "tagesgeld": 0.0, "woche": 0.0, "wochengeld": 0.0, "rest": 0.0, "resttage": 23, "datum": "2026-12-09", "monatstage": 31, "wochentage": 7, "wochenrest": 25}"#,
                ),
                (
                    "chat",
                    1_764_633_600,
                    r#"{"teilung": "tag", "budget": 10.0, "monat": 0.0, "heute": 0.0, "tagesgeld": 0.33, "woche": 0, "wochengeld": 2.26, "rest": 10.0, "resttage": 30, "datum": "2025-12-02", "monatstage": 31, "wochentage": 7, "wochenrest": 31}"#,
                ),
                (
                    "chat",
                    1_796_122_800,
                    r#"{"teilung": "tag", "budget": 10.0, "monat": 9.5, "heute": 0.0, "tagesgeld": 0.02, "woche": 0, "wochengeld": 0.1, "rest": 0.5, "resttage": 31, "datum": "2026-12-01", "monatstage": 31, "wochentage": 6, "wochenrest": 31}"#,
                ),
                (
                    "chat",
                    1_798_455_600,
                    r#"{"teilung": "tag", "budget": 10.0, "monat": 9.5, "heute": 0.0, "tagesgeld": 0.12, "woche": 0, "wochengeld": 0.5, "rest": 0.5, "resttage": 4, "datum": "2026-12-28", "monatstage": 31, "wochentage": 4, "wochenrest": 4}"#,
                ),
                (
                    "chat",
                    1_798_714_800,
                    r#"{"teilung": "tag", "budget": 10.0, "monat": 9.5, "heute": 0.0, "tagesgeld": 0.5, "woche": 0, "wochengeld": 0.5, "rest": 0.5, "resttage": 1, "datum": "2026-12-31", "monatstage": 31, "wochentage": 4, "wochenrest": 4}"#,
                ),
                (
                    "chat",
                    1_803_812_400,
                    r#"{"teilung": "tag", "budget": 10.0, "monat": 0.0, "heute": 0.0, "tagesgeld": 10.0, "woche": 0, "wochengeld": 10.0, "rest": 10.0, "resttage": 1, "datum": "2027-02-28", "monatstage": 28, "wochentage": 7, "wochenrest": 7}"#,
                ),
            ];
            for (konto, zeit, erwartet) in python {
                let lage = KiKasse::oeffnen(&eigen, &andere, konto, zeit).lage(&liste);
                assert_eq!(JsonSchreiber::ZEILE.text(&lage), erwartet.replace("\"woche\": 0,", "\"woche\": 0.0,"), "{konto} {zeit}");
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
            beispiel.buchen_um(MITTWOCH, 0.0, true).expect("buchen");
            assert_eq!(beispiel.sperre(&liste, &ruhig, true).as_deref(), Some("heute schon 30 Reparaturen, morgen geht es weiter"));
            assert_eq!(beispiel.sperre(&liste, &ruhig, false), None, "ohne Reparatur keine Reparaturgrenze");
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
    }

    mod leser {
        use std::{collections::BTreeMap, ffi::OsStr, fs, io::Write as _, os::unix::ffi::OsStrExt};

        use super::{BEISPIELE, TAGEBUCH};
        use crate::{
            Antwort, Anweisungen, Benutzerdatenbank, Briefkasten, Crates, Dice, Einstellungen, GitHub, Https, JsonLeser, JsonSchreiber, JsonWert, KiKasse, Netz, Netzfehler, Part, Projektliste,
            Tagebuch, Warteschlange,
        };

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

        type Leer = crate::tests::Netzattrappe;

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
            type V = crate::Vorschau<crate::Prozesse, crate::tests::Netzattrappe>;
            let wurzel = crate::tests::ordner("leser-vorschau");
            let datei = wurzel.join("srv/vorschau/werft/stand.json");
            fs::create_dir_all(datei.parent().expect("Ordner")).expect("Ordner");
            let mut vorschau = V::mit(wurzel.clone(), &Einstellungen::standard(), "werft".into(), None, crate::Prozesse, crate::tests::Netzattrappe::mit(Vec::new()));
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
            let wurzel = crate::tests::ordner("leser-anweisungen");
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
            let wurzel = crate::tests::ordner("leser-warteschlange");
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
            let wurzel = crate::tests::ordner("leser-ki-strom");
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
                let mut liste = Projektliste { datei: std::path::PathBuf::new(), daten: JsonWert::Tafel(Projektliste::start()) };
                liste.daten.setzen("projekte", JsonWert::Tafel(vec![(Projektliste::kennung(&eingabe), JsonWert::Tafel(vec![("budget".into(), JsonWert::Komma(betrag))]))]));
                assert!(liste.frei(None) >= 0.0 && liste.reserviert(None) == betrag);
                assert!(liste.passt(None, liste.frei(None)).is_none());
            }
            assert!(gefunden > 0, "kein gültiger Betrag erzeugt");
        }

        const MITTWOCH: i64 = 1_796_817_600;
        const KONTEN: [&str; 4] = ["beispiel", "chat", "ölmühle", "neu"];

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
            let liste = Projektliste { datei: std::path::PathBuf::new(), daten: JsonLeser::lesen(BEISPIELE[2].1).expect("Projektliste") };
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
                assert!(matches!(kasse.lage(&liste), JsonWert::Tafel(paare) if paare.len() == 13));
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
                let ziel = crate::tests::ordner("archiv-git");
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
                let ziel = crate::tests::ordner("archiv-ausbruch");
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
                let ziel = crate::tests::ordner("archiv-zufall");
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

    mod fach {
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
                tests::{Kiattrappe, Netzattrappe, fundament::mitschreiben},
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
                assert_eq!(python.len(), 14);
                let rust: Vec<(String, String)> = Modelltafel::AUFGABEN.iter().map(|(aufgabe, modell)| ((*aufgabe).to_owned(), (*modell).to_owned())).collect();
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
                let ordner = crate::tests::ordner("ki-claude");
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
                let wurzel = crate::tests::ordner("ki-hilfe-aufruf");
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
                    "Read,Edit,Write,Glob,Grep,Bash(cargo:*),Bash(uv:*),Bash(python3:*)",
                    "--disallowedTools",
                    "Bash(git push:*)",
                ];
                assert_eq!(argumente, &erwartet);
                assert!(python.contains("WERKZEUGE = \"Read,Edit,Write,Glob,Grep,Bash(cargo:*),Bash(uv:*),Bash(python3:*)\""));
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
                let wurzel = crate::tests::ordner("ki-hilfe-grenzen");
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
                let wurzel = crate::tests::ordner("ki-hilfe-sperre");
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
                let wurzel = crate::tests::ordner("ki-hilfe-schluessel");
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
                let wurzel = crate::tests::ordner("ki-hilfe-hindernis");
                let liste = crate::Projektliste {
                    datei: PathBuf::new(),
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
                let wurzel = crate::tests::ordner("ki-anweisungen");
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
                let wurzel = crate::tests::ordner("ki-warteschlange");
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
                let wurzel = crate::tests::ordner("ki-console");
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
                let wurzel = crate::tests::ordner(name);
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
                let teil = crate::Bauteil { auftrag: "Gesamt".into(), teil: "Teil eins".into(), versuche: 0, grund: String::new(), vorher: String::new() };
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
                let teil =
                    crate::Bauteil { auftrag: "Gesamt".into(), teil: "\n  Erste Zeile des Teils\nzweite".into(), versuche: 2, grund: format!("{}Ende", "x".repeat(4000)), vorher: "chat-alt".into() };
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
                let teil = crate::Bauteil { auftrag: "a".into(), teil: "b".into(), versuche: 0, grund: String::new(), vorher: String::new() };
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
                tests::{Netzattrappe, fundament::mitschreiben},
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
                let wurzel = crate::tests::ordner(&format!("tresor-{name}"));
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
                tests::{Netzattrappe, fundament::mitschreiben},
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
                let wurzel = crate::tests::ordner(&format!("console-{name}"));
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
                let wurzel = crate::tests::ordner(&format!("startpaket-{name}"));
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
                let wurzel = crate::tests::ordner(&format!("tower-{name}"));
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
                let wurzel = crate::tests::ordner(&format!("freigabe-{name}"));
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

            use crate::{
                Aktualisierung, Aktualisierungsbrief, Antwort, Ausgabe, Befehl, Besitzer, Briefkasten, Einrichtung, Einrichtungslage, Fehlschlag, Foundation, Gesuch, JsonLeser, JsonWert, Netzfehler,
                Ort, Part, Prozess, Tier, Werft, tests::leser::archiv::tar,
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
                let wurzel = crate::tests::ordner(&format!("aktualisierung-{name}"));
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
                let wurzel = crate::tests::ordner(&format!("einrichtung-{name}"));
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
                assert!(text.ends_with("- Firewall für Seite, Vorschau und SSH aus dem Heimnetz: fehlt\n11 Schritte offen\n"), "{text}");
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
                Vorschau, VorschauBefehl, Vorschaubrief, Werft, tests::Netzattrappe,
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
                let wurzel = crate::tests::ordner(&format!("vorschau-{name}"));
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
                let wurzel = crate::tests::ordner("vorschau-art");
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
                let wurzel = crate::tests::ordner("vorschau-antwort");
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
    }
}
