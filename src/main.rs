use std::{
    any::Any,
    collections::{BTreeMap, HashMap},
    env,
    ffi::OsString,
    fmt::Write as _,
    fs,
    hash::{DefaultHasher, Hash, Hasher},
    io::{self, BufRead, IsTerminal},
    net::SocketAddr,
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

struct Log;

impl Log {
    fn write(source: &str, event: &str, fields: &[(&str, &str)]) {
        let mut line = format!("{source} {event}");
        for (key, value) in fields {
            let clean: String = value.chars().map(|c| if ('!'..='~').contains(&c) { c } else { '?' }).take(200).collect();
            let _ = write!(line, " {key}={clean}");
        }
        eprintln!("{line}");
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

#[cfg_attr(not(test), expect(dead_code))]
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
    const REGELN: &'static str = "/srv/pruef/strecke/regeln";
    const MOMENT: &'static str = "/srv/pruef/strecke/moment";
    const ROADMAP: &'static str = "/srv/pruef/strecke/roadmap";
    const SPERRE: &'static str = "/srv/pruef/strecke/lauf.lock";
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

    fn text(sekunden: f64) -> String {
        if sekunden == 0.0 || !sekunden.is_finite() {
            return Self::LEER.into();
        }
        let ganz = sekunden.floor();
        if ganz < Self::ERSTE as f64 || ganz > Self::LETZTE as f64 {
            return Self::LEER.into();
        }
        let lokal = ganz as i64 + Self::versatz(ganz as i64);
        let (_, monat, tag) = Self::datum(lokal.div_euclid(Self::TAG));
        let rest = lokal.rem_euclid(Self::TAG);
        format!("{tag:02}.{monat:02}. {:02}:{:02}", rest / 3_600, rest % 3_600 / 60)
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

parts!(Foundation = 1: Log, Settings, Problem, SecurityLog, Secret, Cookies, Client, Throttle, Passwords, Input, Number, Ort, Uhr);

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

parts!(Storage = 2: Database);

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

parts!(Domain = 3: Account, Field, Resources);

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

parts!(Interface = 5: Admin, Auth, SecurityHeaders, RateLimit, BodyLimit, CsrfGuard, Assets, AppState, AdminCommand);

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

#[tokio::main]
async fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let result = if args.first().is_some_and(|first| first == "admin") { AdminCommand::run(&args[1..]).map(|message| println!("{message}")) } else { Server::run().await };
    if let Err(message) = result {
        eprintln!("{message}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    mod fundament {
        use std::{
            env,
            ffi::OsString,
            path::{Path, PathBuf},
        };

        use crate::{Command, Dice, Ort, Part, Uhr};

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
    }
}
