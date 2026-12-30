use std::{
    any::Any,
    collections::{BTreeMap, HashMap},
    env,
    fmt::Write as _,
    fs,
    hash::{DefaultHasher, Hash, Hasher},
    io::{self, BufRead, IsTerminal},
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use axum::serve::{Listener, ListenerExt};
use axum::{
    Json, Router,
    body::{Body, Bytes},
    extract::{ConnectInfo, FromRequestParts, Path as UrlPath, Query, Request, State, rejection::JsonRejection},
    http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header, request::Parts},
    middleware::{self, Next},
    response::{AppendHeaders, IntoResponse, Redirect, Response},
    routing::{MethodRouter, any, delete, get, patch, post},
};
use http_body_util::BodyExt;
use rusqlite::{Connection, OptionalExtension, params, types::Value as SqlValue};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use tokio::signal::unix::{SignalKind, signal};
use tokio_rustls::TlsAcceptor;
use tower::ServiceExt;
use tower_http::{
    catch_panic::CatchPanicLayer,
    services::{ServeDir, ServeFile},
};
use webauthn_rs::prelude::{PasskeyAuthentication, PasskeyRegistration, PublicKeyCredential, RegisterPublicKeyCredential, Url, Uuid, Webauthn, WebauthnBuilder};

use crate::fach::*;
use crate::fundament::*;
use crate::leser::*;
use crate::speicher::*;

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

pub(crate) struct Admin(Account);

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

#[derive(Clone)]
pub(crate) struct Client {
    proxy: Option<IpAddr>,
}

impl Part for Client {
    type Level = Tier<5>;
    const NAME: &'static str = "Client";
    const RULES: &'static [Rule<Self>] =
        &[Rule { text: "Der vertraute Proxy ist eine bestimmte Adresse", holds: |client| client.proxy.is_none_or(|proxy| !proxy.is_unspecified() && !proxy.is_multicast()) }];
}

impl Interface for Client {}

impl Client {
    const UNBEKANNT: &'static str = "unbekannt";

    pub(crate) fn ohne() -> Self {
        Self { proxy: None }
    }

    pub(crate) fn mit(proxy: Option<IpAddr>) -> Self {
        Self { proxy: proxy.map(|proxy| proxy.to_canonical()) }
    }

    pub(crate) fn aus(einstellungen: &Einstellungen) -> Self {
        Self::mit(einstellungen.proxy())
    }

    fn vertraut(&self, gegenstelle: IpAddr) -> bool {
        self.proxy == Some(gegenstelle)
    }

    fn entscheiden(&self, kopf: &HeaderMap, gegenstelle: IpAddr) -> (&'static str, String) {
        if !kopf.contains_key(Weiterleitung::KOPF) {
            return ("Gegenstelle gilt, kein Weiterleitungskopf", gegenstelle.to_string());
        }
        if !self.vertraut(gegenstelle) {
            return ("Weiterleitungskopf ignoriert, die Gegenstelle ist nicht der vertraute Proxy", gegenstelle.to_string());
        }
        match Weiterleitung::letzte(kopf) {
            Some(adresse) => ("Weiterleitungskopf des vertrauten Proxys übernommen", adresse.to_canonical().to_string()),
            None => ("Weiterleitungskopf des vertrauten Proxys unbrauchbar, Gegenstelle gilt", gegenstelle.to_string()),
        }
    }

    pub(crate) fn ip(&self, kopf: &HeaderMap, adresse: Option<&ConnectInfo<SocketAddr>>) -> String {
        let Some(ConnectInfo(gegenstelle)) = adresse else {
            Self::log("adresse", &[("entscheidung", "keine Gegenstelle bekannt"), ("ergebnis", Self::UNBEKANNT)]);
            return Self::UNBEKANNT.to_string();
        };
        let gegenstelle = gegenstelle.ip().to_canonical();
        let (grund, ergebnis) = self.entscheiden(kopf, gegenstelle);
        let weitergeleitet = kopf.get(Weiterleitung::KOPF).and_then(|wert| wert.to_str().ok()).unwrap_or(Log::LEER);
        Self::log("adresse", &[("entscheidung", grund), ("gegenstelle", &gegenstelle.to_string()), ("weitergeleitet", weitergeleitet), ("ergebnis", &ergebnis)]);
        ergebnis
    }
}

pub(crate) struct Auth {
    cookie: &'static str,
    attributes: &'static str,
    client: Client,
    pair: Throttle,
    target: Throttle,
    source: Throttle,
    dummy: String,
}

impl Auth {
    pub(crate) fn new(settings: &Settings) -> Result<Self, String> {
        let attributes = if settings.production { "; Path=/; HttpOnly; SameSite=Lax; Secure" } else { "; Path=/; HttpOnly; SameSite=Lax" };
        let seed = Secret::token().ok_or("Zufallsquelle nicht verfügbar.")?;
        Ok(Self {
            cookie: settings.session_cookie(),
            attributes,
            client: Client::mit(settings.proxy),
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

pub(crate) struct SecurityHeaders {
    headers: Vec<(HeaderName, HeaderValue)>,
}

impl SecurityHeaders {
    const POLICY: &'static str = "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; manifest-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'";

    pub(crate) fn new(production: bool) -> Self {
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

    pub(crate) async fn apply(State(guard): State<Arc<SecurityHeaders>>, request: Request, next: Next) -> Response {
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

pub(crate) struct RateLimit {
    pub(crate) throttle: Throttle,
    pub(crate) client: Client,
}

impl RateLimit {
    pub(crate) async fn apply(State(limit): State<Arc<RateLimit>>, request: Request, next: Next) -> Response {
        if !request.uri().path().starts_with("/api/") {
            return next.run(request).await;
        }
        let ip = limit.client.ip(request.headers(), request.extensions().get::<ConnectInfo<SocketAddr>>());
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

pub(crate) struct BodyLimit;

impl BodyLimit {
    const DRAIN: usize = 16 * 1024 * 1024;

    pub(crate) async fn apply(request: Request, next: Next) -> Response {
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

pub(crate) struct CsrfGuard {
    name: &'static str,
    attributes: &'static str,
    client: Client,
}

impl CsrfGuard {
    pub(crate) fn new(settings: &Settings) -> Self {
        let attributes = if settings.production { "; Path=/; SameSite=Strict; Secure" } else { "; Path=/; SameSite=Strict" };
        Self { name: settings.csrf_cookie(), attributes, client: Client::mit(settings.proxy) }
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

    pub(crate) async fn apply(State(guard): State<Arc<CsrfGuard>>, request: Request, next: Next) -> Response {
        let token = Cookies::get(request.headers(), guard.name);
        let unsafe_method = matches!(*request.method(), Method::POST | Method::PUT | Method::PATCH | Method::DELETE);
        if unsafe_method && !Self::trusted(request.headers(), token.as_deref()) {
            let ip = guard.client.ip(request.headers(), request.extensions().get::<ConnectInfo<SocketAddr>>());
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

pub(crate) struct Assets {
    html: Bytes,
    etag: HeaderValue,
}

impl Assets {
    const IMMUTABLE: &'static str = "public, max-age=31536000, immutable";

    pub(crate) fn load(static_dir: &Path) -> Result<Self, String> {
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
pub(crate) struct AppState {
    pub(crate) database: Database,
    pub(crate) auth: Arc<Auth>,
    pub(crate) files: ServeDir,
    pub(crate) index: ServeFile,
    pub(crate) assets: Option<Arc<Assets>>,
}

impl AppState {
    fn serve(&self, route: MethodRouter<AppState>) -> MethodRouter {
        route.with_state(self.clone())
    }
}

pub(crate) struct AuthRoutes {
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
        let ip = state.auth.client.ip(&headers, Some(&address));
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

pub(crate) struct ResourceRoutes {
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

pub(crate) struct Routes {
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

    pub(crate) fn build(state: AppState) -> Result<Router, String> {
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

pub(crate) struct AdminCommand;

impl AdminCommand {
    const USAGE: &'static str = "Aufruf: cargo run -- admin <E-Mail> [Mandant] [Name]";

    pub(crate) fn run(args: &[String]) -> Result<String, String> {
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

pub(crate) struct EinstellungenBefehl;

impl EinstellungenBefehl {
    pub(crate) const USAGE: &'static str = "Aufruf: werft einstellungen [Datei]";

    pub(crate) fn run(args: &[String]) -> Result<String, String> {
        let einstellungen = match args {
            [] => Einstellungen::laden(),
            [datei] => Einstellungen::lesen(Path::new(datei)),
            _ => return Err(Self::USAGE.into()),
        };
        Ok(JsonSchreiber::DATEI.text(&einstellungen.json()))
    }
}

pub(crate) struct BriefeBefehl;

impl BriefeBefehl {
    pub(crate) const USAGE: &'static str = "Aufruf: werft briefe <Ordner>";

    pub(crate) fn run(args: &[String]) -> Result<String, String> {
        let [ordner] = args else { return Err(Self::USAGE.into()) };
        let briefe = Briefkasten::neu(ordner).briefe().map_err(|fehler| format!("Ordner nicht lesbar ({ordner}): {fehler}"))?;
        if briefe.is_empty() {
            return Ok(format!("Keine Briefe in {ordner}"));
        }
        Ok(briefe.iter().map(Brief::zeile).collect::<Vec<_>>().join("\n"))
    }
}

pub(crate) struct StandardBefehl;

impl StandardBefehl {
    pub(crate) const USAGE: &'static str = "Aufruf: werft standard";

    pub(crate) fn run(args: &[String], aus: &mut dyn io::Write) -> Result<i32, String> {
        if !args.is_empty() {
            return Err(Self::USAGE.into());
        }
        let ordner = env::current_dir().map_err(|fehler| format!("Arbeitsordner nicht lesbar: {fehler}"))?;
        Standardpruefung::neu().ausfuehren(&ordner, aus).map_err(|fehler| format!("Prüfung in {} abgebrochen: {fehler}", ordner.display()))
    }
}

pub(crate) struct TresorBefehl;

impl TresorBefehl {
    pub(crate) const EINLAGERN: &'static str = "Aufruf: werft tresor";
    pub(crate) const BESTAND: &'static str = "Aufruf: werft tresor-bestand";

    pub(crate) fn einlagern(args: &[String], _: &mut dyn io::Write) -> Result<i32, String> {
        if !args.is_empty() {
            return Err(Self::EINLAGERN.into());
        }
        Ok(Tresor::neu().einlagern())
    }

    pub(crate) fn bestand(args: &[String], _: &mut dyn io::Write) -> Result<i32, String> {
        if !args.is_empty() {
            return Err(Self::BESTAND.into());
        }
        Ok(Tresor::neu().bestand())
    }
}

pub(crate) struct ConsoleBefehl;

impl ConsoleBefehl {
    pub(crate) const USAGE: &'static str = "Aufruf: werft console";
    const SCHLUESSEL: &'static str = "admin-key";

    pub(crate) fn run(args: &[String], _: &mut dyn io::Write) -> Result<i32, String> {
        if !args.is_empty() {
            return Err(Self::USAGE.into());
        }
        Self::abfragen(Path::new("/"), Console::neu)
    }

    pub(crate) fn abfragen<A: Anfrage>(wurzel: &Path, console: impl FnOnce(&str) -> Console<A>) -> Result<i32, String> {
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

pub(crate) struct StartpaketBefehl;

impl StartpaketBefehl {
    pub(crate) const USAGE: &'static str = "Aufruf: werft startpaket (im Ordner des Startpakets)";

    pub(crate) fn run(args: &[String], aus: &mut dyn io::Write) -> Result<i32, String> {
        if !args.is_empty() {
            return Err(Self::USAGE.into());
        }
        let quelle = env::current_dir().map_err(|fehler| format!("Arbeitsordner nicht lesbar: {fehler}"))?;
        Startpaket::neu(quelle).einrichten(aus)
    }
}

pub(crate) struct VorschauBefehl;

impl VorschauBefehl {
    pub(crate) const ALLE: &'static str = "Aufruf: werft vorschau";
    pub(crate) const ZEIGEN: &'static str = "Aufruf: werft zeigen <Projekt>";
    const KEINE: i32 = 2;

    pub(crate) fn alle(args: &[String], _: &mut dyn io::Write) -> Result<i32, String> {
        if !args.is_empty() {
            return Err(Self::ALLE.into());
        }
        Ok(Vorschau::neu().alle())
    }

    pub(crate) fn zeigen(args: &[String], aus: &mut dyn io::Write) -> Result<i32, String> {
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

pub(crate) struct FreigabeBefehl;

impl FreigabeBefehl {
    pub(crate) const USAGE: &'static str = "Aufruf: werft freigabe";

    pub(crate) fn run(args: &[String], _: &mut dyn io::Write) -> Result<i32, String> {
        if !args.is_empty() {
            return Err(Self::USAGE.into());
        }
        Ok(Freigabe::neu().alle())
    }
}

pub(crate) struct AktualisierungBefehl;

impl AktualisierungBefehl {
    const AKTUALISIEREN: &'static str = "Aufruf: werft aktualisieren";
    const INSTALLIEREN: &'static str = "Aufruf: werft installieren [--pruefen]";

    pub(crate) fn aktualisieren(args: &[String], _: &mut dyn io::Write) -> Result<i32, String> {
        if !args.is_empty() {
            return Err(Self::AKTUALISIEREN.into());
        }
        Ok(Aktualisierung::neu().alle())
    }

    pub(crate) fn installieren(args: &[String], aus: &mut dyn io::Write) -> Result<i32, String> {
        let nur_pruefen = match args {
            [] => false,
            [schalter] if schalter == "--pruefen" => true,
            _ => return Err(Self::INSTALLIEREN.into()),
        };
        Einrichtung::neu().ausfuehren(nur_pruefen, aus)
    }
}

pub(crate) struct LaufBefehl;

impl LaufBefehl {
    pub(crate) const LAUF: &'static str = "Aufruf: werft lauf";
    pub(crate) const NACHARBEIT: &'static str = "Aufruf: werft nacharbeit";

    pub(crate) fn lauf(args: &[String], _: &mut dyn io::Write) -> Result<i32, String> {
        if !args.is_empty() {
            return Err(Self::LAUF.into());
        }
        Ok(Self::starten("Prüflauf", Lauf::durchlauf))
    }

    pub(crate) fn nacharbeit(args: &[String], _: &mut dyn io::Write) -> Result<i32, String> {
        if !args.is_empty() {
            return Err(Self::NACHARBEIT.into());
        }
        Ok(Self::starten("Nacharbeit", Lauf::nacharbeiten))
    }

    fn lauf_neu() -> Result<Lauf, String> {
        Ort::umgebung().map(|ort| Lauf::neu(&ort))
    }

    fn starten(wer: &'static str, arbeit: fn(&mut Lauf) -> i32) -> i32 {
        let mut lauf = match Self::lauf_neu() {
            Ok(lauf) => lauf,
            Err(fehler) => {
                Self::log("starten", &[("wer", wer), ("ergebnis", &fehler)]);
                return 1;
            }
        };
        let aktiv = Arc::clone(&lauf.aktiv);
        Abschied::anmelden(wer, move || match Self::lauf_neu() {
            Ok(lauf) => lauf.mit_aktiv(aktiv).unterbrochen(),
            Err(fehler) => Self::log("abschied", &[("wer", wer), ("ergebnis", &fehler)]),
        });
        let beginn = Instant::now();
        let code = arbeit(&mut lauf);
        Self::log("starten", &[("wer", wer), ("dauer", &format!("{:.1} s", beginn.elapsed().as_secs_f64())), ("ergebnis", &format!("Code {code}"))]);
        code
    }
}

pub(crate) struct PasskeyBefehl;

impl PasskeyBefehl {
    pub(crate) const USAGE: &'static str = "Aufruf: werft passkey-code";

    pub(crate) fn run(args: &[String], aus: &mut dyn io::Write) -> Result<i32, String> {
        if !args.is_empty() {
            return Err(Self::USAGE.into());
        }
        let ort = Ort::umgebung()?;
        Self::ausstellen(&Passkeys::an(&ort.wurzel().join(Ort::PASSKEYS.trim_start_matches('/'))), Uhr::jetzt(), aus)
    }

    pub(crate) fn ausstellen(passkeys: &Passkeys, jetzt: f64, aus: &mut dyn io::Write) -> Result<i32, String> {
        let gebrochen = passkeys.broken();
        if !gebrochen.is_empty() {
            return Err(format!("Passkey-Speicher ungültig: {}.", gebrochen.join("; ")));
        }
        if passkeys.anzahl() > 0 {
            return Err("Es gibt schon einen Passkey. Weitere Passkeys registriert man mit einer Sitzung.".into());
        }
        let code = passkeys.ausstellen(jetzt).map_err(|fehler| format!("Code konnte nicht gespeichert werden: {fehler}"))?;
        let minuten = Passkeys::CODE_FRIST / 60.0;
        writeln!(aus, "Code für den ersten Passkey: {}\nEr gilt {minuten:.0} Minuten und genau einmal.", Passkeys::anzeige(&code)).map_err(|fehler| format!("Ausgabe nicht möglich: {fehler}"))?;
        Ok(0)
    }
}

parts!(Interface = 5: Admin, Auth, SecurityHeaders, RateLimit, BodyLimit, CsrfGuard, Assets, AppState, AdminCommand, EinstellungenBefehl, BriefeBefehl, StandardBefehl, TresorBefehl, ConsoleBefehl, StartpaketBefehl, VorschauBefehl, FreigabeBefehl, AktualisierungBefehl, LaufBefehl, PasskeyBefehl);

pub(crate) struct Lage<P: Prozess = Prozesse, A: Anfrage = Https> {
    wurzel: PathBuf,
    kasse: PathBuf,
    andere: Vec<PathBuf>,
    schluessel: PathBuf,
    tower: Tower<P>,
    crates: Crates<A>,
    jetzt: fn() -> f64,
    fassung: std::sync::OnceLock<String>,
}

impl<P: Prozess, A: Anfrage> Part for Lage<P, A> {
    type Level = Tier<5>;
    const NAME: &'static str = "Lage";
    const RULES: &'static [Rule<Self>] = &[Rule { text: "Die Wurzel der Lage ist ein Ordner", holds: |lage| lage.wurzel.is_dir() }];
}

impl<P: Prozess, A: Anfrage> Interface for Lage<P, A> {}

impl Lage {
    fn fuer(ort: &Ort) -> Self {
        let wurzel = ort.wurzel().to_path_buf();
        let unter = |datei: &Path| wurzel.join(datei.strip_prefix("/").unwrap_or(datei));
        let kasse = ort.kasse();
        let andere = Ort::KASSEN.iter().map(|(_, datei)| Ort::fest(datei)).filter(|datei| *datei != kasse).map(unter).collect();
        let tower = Tower::mit(wurzel.clone(), &Einstellungen::laden(), Prozesse);
        Self::mit(wurzel.clone(), unter(kasse), andere, ort.schluessel(), tower, Crates::neu(), Uhr::jetzt)
    }
}

impl<P: Prozess, A: Anfrage> Lage<P, A> {
    const AUSGEFALLEN: &'static str = "–";
    const HAENGT: f64 = 3_000.0;
    const LIVE_ALTER: f64 = 1_200.0;
    const LIVE_ENDE: u64 = 8_192;
    const VERBOT: &'static [&'static str] = &["kein", "keine", "keinen", "nie", "niemals", "verboten", "nur"];
    const PFLICHT: &'static [&'static str] = &["jede", "jeder", "jedes", "immer", "pflicht"];
    const VERLAUFSARTEN: &'static [&'static str] = &["tut", "denkt", "start", "ende"];
    const BERICHTE: usize = 10;
    const TAGEBUCHARTEN: &'static [&'static str] = &["lauf", "ki", "anweisung", "system", "freigabe", "entscheidung", "tresor", "projekt", "kasse", "auftrag", "regeln"];
    const TAGEBUCHZEILEN: usize = 60;
    const GESPRAECHSZEILEN: usize = 30;
    const VERLAUFSZEILEN: usize = 80;
    const VERLAUF: &'static str = "verlauf.jsonl";
    const FASSUNG: &'static [&'static str] = &["index.html", "app.js", "styles.css"];
    const FASSUNGSLAENGE: usize = 16;
    const CONSOLE_FEHLT: &'static str = "noch keine Abfrage";
    const CONSOLE_FEHLER: usize = 120;
    const CONSOLE_STAND: usize = 16;
    const UHRZEIT: usize = 5;
    const SCHLUESSEL_FEHLT: &'static str = "fehlt noch";
    const ALLGEMEIN: &'static str = "allgemein";
    const BERICHTSDATEIEN: &'static [(&'static str, &'static str)] = &[("bericht", "bericht.md"), ("patch", "reparatur.patch")];

    fn mit(wurzel: PathBuf, kasse: PathBuf, andere: Vec<PathBuf>, schluessel: PathBuf, tower: Tower<P>, crates: Crates<A>, jetzt: fn() -> f64) -> Self {
        Self { wurzel, kasse, andere, schluessel, tower, crates, jetzt, fassung: std::sync::OnceLock::new() }
    }

    fn ort(&self, fest: &str) -> PathBuf {
        self.wurzel.join(fest.trim_start_matches('/'))
    }

    fn text(wert: &str) -> JsonWert {
        JsonWert::Text(wert.to_owned())
    }

    fn ganz(zahl: i64) -> JsonWert {
        JsonWert::Ganz(zahl.to_string())
    }

    fn zahl(wert: Option<&JsonWert>) -> f64 {
        wert.and_then(Projektliste::zahl).unwrap_or(0.0)
    }

    fn oder(daten: &JsonWert, name: &str, sonst: JsonWert) -> JsonWert {
        daten.feld(name).cloned().unwrap_or(sonst)
    }

    fn zeit(wert: Option<&JsonWert>) -> JsonWert {
        Self::text(&Uhr::text(Self::zahl(wert)))
    }

    fn dauer(sekunden: f64) -> String {
        Uhr::dauer(if sekunden.is_finite() { sekunden as i64 } else { 0 })
    }

    fn kurz(wert: Option<&JsonWert>, sonst: &str, stellen: usize) -> String {
        let text = match wert {
            Some(wert) if KiKasse::wahr(wert) => Projektliste::wort(Some(wert)),
            _ => sonst.to_owned(),
        };
        text.chars().take(stellen).collect()
    }

    fn gruppiert(ziffern: &str) -> String {
        let (vorzeichen, rest) = ziffern.strip_prefix('-').map_or(("", ziffern), |rest| ("-", rest));
        let mut aus = String::from(vorzeichen);
        for (stelle, ziffer) in rest.chars().enumerate() {
            if stelle > 0 && (rest.len() - stelle) % 3 == 0 {
                aus.push('.');
            }
            aus.push(ziffer);
        }
        aus
    }

    fn gb(zahl: f64) -> String {
        format!("{} GB", Self::gruppiert(&format!("{:.0}", zahl / 1e9)))
    }

    fn menge(zahl: f64) -> String {
        (if zahl >= 1e12 { format!("{:.1} TB", zahl / 1e12) } else { format!("{:.0} GB", zahl / 1e9) }).replace('.', ",")
    }

    fn geld(betrag: f64) -> String {
        format!("{betrag:.2}").replace('.', ",")
    }

    fn prozent(rest: f64, gesamt: f64) -> JsonWert {
        Self::ganz((100.0 - rest / gesamt.max(1.0) * 100.0).round_ties_even() as i64)
    }

    fn iso(text: &str) -> Option<f64> {
        let (datum, uhr) = text.split_once(['T', ' '])?;
        let mut teile = datum.split('-').map(str::parse::<i64>);
        let (Some(Ok(jahr)), Some(Ok(monat)), Some(Ok(tag)), None) = (teile.next(), teile.next(), teile.next(), teile.next()) else { return None };
        let stelle = uhr.find(['Z', '+', '-']).unwrap_or(uhr.len());
        let (zeit, zone) = uhr.split_at(stelle);
        let mut teile = zeit.split(':');
        let stunde: i64 = teile.next()?.parse().ok()?;
        let minute: i64 = teile.next()?.parse().ok()?;
        let sekunden: f64 = teile.next().map_or(Some(0.0), |sekunden| sekunden.parse().ok())?;
        let versatz = match zone.chars().next() {
            None | Some('Z') => 0,
            Some(vorzeichen) => {
                let (st, mi) = zone[1..].split_once(':')?;
                let summe = st.parse::<i64>().ok()? * 3_600 + mi.parse::<i64>().ok()? * 60;
                if vorzeichen == '-' { -summe } else { summe }
            }
        };
        Some((Uhr::tage(jahr, monat, tag) * Uhr::TAG + stunde * 3_600 + minute * 60 - versatz) as f64 + sekunden)
    }

    fn kassenlage(&self, kasse: &KiKasse, liste: &Projektliste) -> JsonWert {
        let JsonWert::Tafel(paare) = kasse.lage(liste) else { return JsonWert::Tafel(Vec::new()) };
        JsonWert::Tafel(paare)
    }

    fn ergebnis(eintrag: &JsonWert, laeuft: bool) -> &'static str {
        let seit = eintrag.feld("laeuft_seit");
        if laeuft && seit.is_some_and(KiKasse::wahr) && Self::zahl(eintrag.feld("beginn")) < Self::zahl(seit) {
            return "läuft";
        }
        match eintrag.feld("code") {
            None => "noch nie",
            Some(code) if !matches!(code, JsonWert::Nichts | JsonWert::Text(_) | JsonWert::Liste(_) | JsonWert::Tafel(_)) && Self::zahl(Some(code)) == 0.0 => "grün",
            Some(_) => "rot",
        }
    }

    fn pruefungen(projekt: &Projekt, eintrag: &JsonWert, laeuft: bool) -> JsonWert {
        let seit = if Self::ergebnis(eintrag, laeuft) == "läuft" { Self::zahl(eintrag.feld("laeuft_seit")) } else { 0.0 };
        let mut vorne = true;
        let mut liste = Vec::new();
        if let JsonWert::Tafel(paare) = projekt.pruefungen() {
            for (name, daten) in paare {
                let mut stand = if matches!(daten.feld("result"), Some(JsonWert::Text(ergebnis)) if ergebnis == "ok") { "grün" } else { "rot" };
                if seit != 0.0 && Self::zahl(daten.feld("attempt_at")) < seit {
                    stand = if vorne { "läuft" } else { "wartet" };
                    vorne = false;
                }
                liste.push(Kostenbuch::tafel(vec![
                    ("name", Self::text(&name)),
                    ("stand", Self::text(stand)),
                    ("erfolg", Self::text(&Self::kurz(daten.feld("success_iso"), Self::AUSGEFALLEN, 16))),
                    ("faellig", Self::text(&Self::kurz(daten.feld("next_due"), Self::AUSGEFALLEN, usize::MAX))),
                ]));
            }
        }
        JsonWert::Liste(liste)
    }

    fn regelart(text: &str) -> &'static str {
        let wort: String = text.split(' ').next().unwrap_or_default().to_lowercase().chars().filter(|zeichen| zeichen.is_alphanumeric() || *zeichen == '_').collect();
        let klein = text.to_lowercase();
        if Self::VERBOT.contains(&wort.as_str()) {
            "verbot"
        } else if Self::PFLICHT.contains(&wort.as_str()) || klein.contains(" ist pflicht") || format!(" {klein} ").contains(" muss ") {
            "pflicht"
        } else {
            "regel"
        }
    }

    fn trenner(zelle: &str) -> bool {
        let rest = zelle.strip_prefix(':').unwrap_or(zelle);
        let rest = rest.strip_suffix(':').unwrap_or(rest);
        rest.len() >= 3 && rest.bytes().all(|zeichen| zeichen == b'-')
    }

    fn gliedern(text: &str) -> Vec<(String, JsonWert)> {
        let (mut titel, mut abschnitte, mut block) = (String::new(), Vec::<JsonWert>::new(), false);
        for (nummer, zeile) in Tagebuch::zeilen(text).into_iter().enumerate() {
            let rein = zeile.trim();
            let nummer = nummer as i64;
            if rein.starts_with("```") {
                block = !block;
                continue;
            }
            if block || rein.is_empty() {
                continue;
            }
            if let Some(rest) = rein.strip_prefix("# ").filter(|_| titel.is_empty()) {
                titel = rest.trim().to_owned();
                continue;
            }
            if rein.starts_with('#') {
                abschnitte.push(Kostenbuch::tafel(vec![
                    ("titel", Self::text(rein.trim_start_matches('#').trim())),
                    ("zeilen", JsonWert::Liste(Vec::new())),
                    ("tabelle", JsonWert::Liste(Vec::new())),
                    ("zeile", Self::ganz(nummer)),
                ]));
                continue;
            }
            if abschnitte.is_empty() {
                abschnitte.push(Kostenbuch::tafel(vec![
                    ("titel", Self::text("Grundsatz")),
                    ("zeilen", JsonWert::Liste(Vec::new())),
                    ("tabelle", JsonWert::Liste(Vec::new())),
                    ("zeile", Self::ganz(-1)),
                ]));
            }
            let Some(teil) = abschnitte.last_mut() else { continue };
            if rein.starts_with('|') {
                let zellen: Vec<&str> = rein.trim_matches('|').split('|').map(str::trim).collect();
                if !zellen.iter().filter(|zelle| !zelle.is_empty()).all(|zelle| Self::trenner(zelle))
                    && let Some(JsonWert::Liste(tabelle)) = teil.feld_mut("tabelle")
                {
                    tabelle.push(JsonWert::Liste(zellen.into_iter().map(Self::text).collect()));
                }
                continue;
            }
            let rein = Self::aufzaehlung(rein);
            if (rein.starts_with("Wächter:") || rein.starts_with("Heimat:"))
                && let Some((art, rest)) = rein.split_once(':')
                && let Some(JsonWert::Liste(zeilen)) = teil.feld_mut("zeilen")
                && let Some(letzte) = zeilen.last_mut()
            {
                letzte.setzen(&art.to_lowercase().replace('ä', "ae"), Self::text(rest.trim()));
                letzte.setzen("bis", Self::ganz(nummer));
                continue;
            }
            let (regel, waechter) = rein.split_once(" Wächter: ").unwrap_or((rein, ""));
            if let Some(JsonWert::Liste(zeilen)) = teil.feld_mut("zeilen") {
                zeilen.push(Kostenbuch::tafel(vec![
                    ("text", Self::text(regel.trim())),
                    ("art", Self::text(Self::regelart(regel))),
                    ("waechter", Self::text(waechter.trim())),
                    ("zeile", Self::ganz(nummer)),
                    ("bis", Self::ganz(nummer)),
                ]));
            }
        }
        let (mut bewacht, mut regeln) = (0, 0);
        for teil in &abschnitte {
            if let Some(JsonWert::Liste(zeilen)) = teil.feld("zeilen") {
                regeln += zeilen.len() as i64;
                bewacht += zeilen.iter().filter(|zeile| matches!(zeile.feld("waechter"), Some(JsonWert::Text(waechter)) if !waechter.is_empty() && !waechter.contains("nichts prüft"))).count() as i64;
            }
        }
        vec![("titel".into(), Self::text(&titel)), ("abschnitte".into(), JsonWert::Liste(abschnitte)), ("bewacht".into(), Self::ganz(bewacht)), ("regeln".into(), Self::ganz(regeln))]
    }

    fn aufzaehlung(rein: &str) -> &str {
        let ziffern = rein.bytes().take_while(u8::is_ascii_digit).count();
        let marke = if ziffern > 0 && rein[ziffern..].starts_with('.') { Some(ziffern + 1) } else { rein.chars().next().filter(|zeichen| matches!(zeichen, '-' | '*' | '•')).map(char::len_utf8) };
        match marke {
            Some(laenge) if rein[laenge..].starts_with(char::is_whitespace) => rein[laenge..].trim_start(),
            _ => rein,
        }
    }

    fn regeln(&self, projekt: &Projekt) -> JsonWert {
        let text: String = projekt.regeln_lesen().chars().take(KiHilfe::<Claude, Prozesse>::GROESSE).collect();
        let mut vorschlag = JsonLeser::datei_tafel::<Self>(&self.ort(Ort::REGELN).join(format!("{}.json", projekt.kennung))).filter(|paare| !paare.is_empty()).map(JsonWert::Tafel);
        if let Some(vorschlag) = vorschlag.as_mut() {
            let zeit = Self::zeit(vorschlag.feld("zeit"));
            vorschlag.setzen("zeit", zeit);
            if let Some(JsonWert::Text(inhalt)) = vorschlag.feld("text").cloned().filter(KiKasse::wahr) {
                for (name, wert) in Self::gliedern(&inhalt) {
                    vorschlag.setzen(&name, wert);
                }
            }
        }
        let mut aus = Self::gliedern(&text);
        aus.push(("text".into(), Self::text(&text)));
        aus.push(("vorschlag".into(), vorschlag.unwrap_or(JsonWert::Nichts)));
        let system = RegelHelfer::KAESTEN.iter().map(|(titel, art, hilfe)| Kostenbuch::tafel(vec![("titel", Self::text(titel)), ("art", Self::text(art)), ("hilfe", Self::text(hilfe))])).collect();
        aus.push(("system".into(), JsonWert::Liste(system)));
        JsonWert::Tafel(aus)
    }

    fn haengt(&self, daten: JsonWert) -> JsonWert {
        let mut daten = daten;
        if matches!(daten.feld("status"), Some(JsonWert::Text(status)) if status == "läuft") && (self.jetzt)() - Self::zahl(daten.feld("beginn")) > Self::HAENGT {
            daten.setzen("status", Self::text("gescheitert"));
            daten.setzen("grund", Self::text("Abgebrochen, es kam nach 50 Minuten kein Ergebnis."));
        }
        daten
    }

    fn leer() -> JsonWert {
        Kostenbuch::tafel(vec![("status", Self::text("leer"))])
    }

    fn roadmap(&self, projekt: &Projekt) -> JsonWert {
        let daten = self.haengt(Momentaufnahme::lesen(&self.ort(Ort::ROADMAP), &projekt.kennung));
        if !KiKasse::wahr(&daten) {
            return Self::leer();
        }
        let mut aus = daten.clone();
        aus.setzen("zeit", Self::zeit(daten.feld("zeit")));
        aus
    }

    fn moment(&self, projekt: &Projekt) -> JsonWert {
        let ordner = self.ort(Ort::MOMENT);
        let daten = self.haengt(Momentaufnahme::lesen(&ordner, &projekt.kennung));
        if !KiKasse::wahr(&daten) {
            return Self::leer();
        }
        let fakten = daten.feld("fakten").filter(|fakten| KiKasse::wahr(fakten)).cloned().unwrap_or_else(|| JsonWert::Tafel(Vec::new()));
        let mut git = daten.feld("fakten").and_then(|fakten| fakten.feld("git")).filter(|git| KiKasse::wahr(git)).cloned().unwrap_or_else(|| JsonWert::Tafel(Vec::new()));
        git.setzen("zeit", Self::zeit(git.feld("zeit")));
        let mut fakten = fakten;
        fakten.setzen("git", git);
        let mut aus = daten.clone();
        aus.setzen("zeit", Self::zeit(daten.feld("zeit")));
        aus.setzen("bild_zeit", Self::zeit(daten.feld("bild_zeit")));
        aus.setzen("fortschritt", Momentaufnahme { ordner }.fortschritt(&projekt.kennung, &daten, (self.jetzt)()).unwrap_or(JsonWert::Nichts));
        aus.setzen("fakten", fakten);
        aus
    }

    fn veroeffentlichung(stand: &JsonWert) -> JsonWert {
        if !KiKasse::wahr(stand) {
            return JsonWert::Nichts;
        }
        Kostenbuch::tafel(vec![
            ("status", Self::oder(stand, "status", Self::text(""))),
            ("version", Self::oder(stand, "version", Self::text(""))),
            ("paket", Self::oder(stand, "paket", JsonWert::Wahrheit(true))),
            ("titel", Self::oder(stand, "titel", Self::text(""))),
            ("url", Self::oder(stand, "url", Self::text(""))),
            ("meldung", Self::oder(stand, "meldung", Self::text(""))),
            ("zeit", Self::zeit(stand.feld("zeit"))),
        ])
    }

    fn vorschau(&self, kennung: &str) -> JsonWert {
        let vorschau = Vorschau::mit(self.wurzel.clone(), &Einstellungen::standard(), String::new(), None, Prozesse, Https);
        let Some(eintrag) = vorschau.eintrag(kennung).filter(KiKasse::wahr) else { return JsonWert::Nichts };
        Kostenbuch::tafel(vec![
            ("port", Self::oder(&eintrag, "port", JsonWert::Nichts)),
            ("zustand", Self::oder(&eintrag, "zustand", Self::text(""))),
            ("meldung", Self::oder(&eintrag, "meldung", Self::text(""))),
            ("sha", Self::oder(&eintrag, "sha", Self::text(""))),
            ("zeit", Self::zeit(eintrag.feld("zeit"))),
        ])
    }

    fn schaetzung(&self, auftrag: &JsonWert, teile: &[JsonWert], beginn: f64) -> Vec<(&'static str, JsonWert)> {
        let jetzt = (self.jetzt)();
        let fertig = Self::zahl(auftrag.feld("aktuell")).min(teile.len() as f64);
        let mut laufend = if beginn != 0.0 { jetzt - beginn } else { 0.0 };
        let von = [teile.first().and_then(|teil| teil.feld("beginn")), auftrag.feld("zeit")].into_iter().flatten().find(|wert| KiKasse::wahr(wert));
        let start = Self::zahl(von);
        let schnitt = if fertig != 0.0 && start != 0.0 && beginn != 0.0 {
            Some(((beginn - start) / fertig).max(60.0))
        } else if fertig != 0.0 && start != 0.0 {
            let schnitt = ((jetzt - start) / (fertig + 0.5)).max(60.0);
            laufend = schnitt / 2.0;
            Some(schnitt)
        } else {
            None
        };
        let anteil = schnitt.map_or(0.0, |schnitt| (laufend / schnitt).min(0.95));
        let fortschritt = Self::ganz(((fertig + anteil) / teile.len() as f64 * 100.0).round_ties_even() as i64);
        let Some(schnitt) = schnitt else { return vec![("fortschritt", fortschritt), ("rest", Self::text("")), ("fertig_um", Self::text(""))] };
        let rest = (schnitt * (teile.len() as f64 - fertig) - laufend).max(60.0);
        vec![("fortschritt", fortschritt), ("rest", Self::text(&format!("ca. {}", Self::dauer(rest)))), ("fertig_um", Self::text(&Uhr::text(jetzt + rest)))]
    }

    fn grob(sekunden: f64) -> String {
        if sekunden < 60.0 {
            "weniger als 1 min".to_owned()
        } else if sekunden < 7_200.0 {
            format!("{} min", (sekunden / 60.0).floor() as i64)
        } else {
            Self::dauer(sekunden)
        }
    }

    fn verlauf(&self, kennung: &str) -> Option<JsonWert> {
        let berichte = self.ort(Ort::BERICHTE);
        let vorsatz = format!("{kennung}-");
        let ordner = fs::read_dir(&berichte)
            .ok()?
            .flatten()
            .filter(|eintrag| eintrag.file_name().to_string_lossy().starts_with(&vorsatz) && eintrag.path().is_dir())
            .max_by_key(|eintrag| eintrag.file_name())?;
        let datei = ordner.path().join("verlauf.jsonl");
        let stand = fs::metadata(&datei).ok().filter(fs::Metadata::is_file)?;
        let alter = stand.modified().ok().and_then(|zeit| zeit.duration_since(UNIX_EPOCH).ok()).map_or(0.0, |zeit| zeit.as_secs_f64());
        if (self.jetzt)() - alter > Self::LIVE_ALTER {
            return None;
        }
        let mut quelle = fs::File::open(&datei).ok()?;
        io::Seek::seek(&mut quelle, io::SeekFrom::Start(stand.len().saturating_sub(Self::LIVE_ENDE))).ok()?;
        let mut roh = Vec::new();
        io::Read::read_to_end(&mut quelle, &mut roh).ok()?;
        let text = String::from_utf8_lossy(&roh);
        Tagebuch::zeilen(&text)
            .into_iter()
            .rev()
            .filter_map(|zeile| JsonLeser::lesen(zeile.as_bytes()).ok())
            .find(|letzter| matches!(letzter, JsonWert::Tafel(_)) && matches!(letzter.feld("art"), Some(JsonWert::Text(art)) if Self::VERLAUFSARTEN.contains(&art.as_str())))
    }

    fn live(&self, kennung: &str, auftrag: &JsonWert, teile: &[JsonWert]) -> JsonWert {
        let status = matches!(auftrag.feld("status"), Some(JsonWert::Text(status)) if status == "baut" || status == "veröffentlicht gerade");
        if !status || teile.is_empty() {
            return JsonWert::Nichts;
        }
        let aktuell = Self::zahl(auftrag.feld("aktuell"));
        let teil = &teile[(aktuell.max(0.0) as usize).min(teile.len() - 1)];
        let beginn = Self::zahl(teil.feld("beginn"));
        let jetzt = (self.jetzt)();
        let mut sicht = Kostenbuch::tafel(vec![
            ("seit", Self::text(&if beginn != 0.0 { Self::grob(jetzt - beginn) } else { String::new() })),
            ("modell", Self::text("")),
            ("art", Self::text("")),
            ("text", Self::text("")),
            ("vor", Self::text("")),
            ("teil", Self::ganz((aktuell + 1.0).min(teile.len() as f64) as i64)),
            ("teile", Self::ganz(teile.len() as i64)),
        ]);
        for (name, wert) in self.schaetzung(auftrag, teile, beginn) {
            sicht.setzen(name, wert);
        }
        if !matches!(teil.feld("status"), Some(JsonWert::Text(status)) if status == "in Arbeit") {
            return sicht;
        }
        if let Some(letzter) = self.verlauf(kennung) {
            let zeit = letzter.feld("zeit").filter(|zeit| KiKasse::wahr(zeit)).map_or(jetzt, |zeit| Self::zahl(Some(zeit)));
            sicht.setzen("modell", Self::text(&Self::kurz(letzter.feld("modell"), "", usize::MAX)));
            sicht.setzen("art", Self::text(&Self::kurz(letzter.feld("art"), "", usize::MAX)));
            sicht.setzen("text", Self::text(&Self::kurz(letzter.feld("text"), "", 240)));
            sicht.setzen("vor", Self::text(&Self::grob(jetzt - zeit)));
        }
        sicht
    }

    fn auftrag(&self, auftrag: Option<&JsonWert>, kennung: &str) -> JsonWert {
        let Some(auftrag) = auftrag.filter(|auftrag| KiKasse::wahr(auftrag)) else { return JsonWert::Nichts };
        let teile: Vec<JsonWert> = match auftrag.feld("teile") {
            Some(JsonWert::Liste(teile)) => teile.clone(),
            _ => Vec::new(),
        };
        let live = if kennung.is_empty() { JsonWert::Nichts } else { self.live(kennung, auftrag, &teile) };
        let sichten = teile
            .iter()
            .map(|teil| {
                Kostenbuch::tafel(vec![
                    ("text", Self::oder(teil, "text", Self::text(""))),
                    ("status", Self::oder(teil, "status", Self::text(""))),
                    ("versuche", Self::oder(teil, "versuche", Self::ganz(0))),
                    ("version", Self::oder(teil, "version", Self::text(""))),
                    ("titel", Self::oder(teil, "titel", Self::text(""))),
                    ("bericht", Self::oder(teil, "bericht", Self::text(""))),
                ])
            })
            .collect();
        Kostenbuch::tafel(vec![
            ("text", Self::oder(auftrag, "text", Self::text(""))),
            ("status", Self::oder(auftrag, "status", Self::text(""))),
            ("grund", Self::oder(auftrag, "grund", Self::text(""))),
            ("live", live),
            ("zeit", Self::zeit(auftrag.feld("zeit"))),
            ("aktuell", Self::oder(auftrag, "aktuell", Self::ganz(0))),
            ("weggelassen", Self::oder(auftrag, "weggelassen", JsonWert::Liste(Vec::new()))),
            ("einschaetzung", Self::oder(auftrag, "einschaetzung", JsonWert::Nichts)),
            ("ziel", Lauf::<Claude, Prozesse, Https>::ziel(auftrag.feld("ziel"))),
            ("teile", JsonWert::Liste(sichten)),
        ])
    }

    fn einrichtung(&self, projekt: &Projekt) -> JsonWert {
        let (pakete, version) = match (Projekt::pakete(&projekt.ordner), Freigabe::<Prozesse, Https>::version(&projekt.ordner)) {
            (Ok((pakete, _)), Ok(version)) => (pakete, version),
            _ => (Vec::new(), String::new()),
        };
        let crates = pakete
            .iter()
            .map(|name| {
                let online = self.crates.paket(name);
                Kostenbuch::tafel(vec![
                    ("name", Self::text(name)),
                    ("url", Self::text(&format!("https://crates.io/crates/{name}"))),
                    ("version", Self::text(online.as_ref().map_or("", |paket| &paket.version))),
                    ("downloads", Self::ganz(online.as_ref().map_or(0, |paket| paket.downloads))),
                    ("zeit", Self::text(&online.as_ref().map_or_else(String::new, |paket| Uhr::text(Self::iso(&paket.zeit).unwrap_or(0.0))))),
                    ("erreichbar", JsonWert::Wahrheit(online.is_some())),
                ])
            })
            .collect();
        Kostenbuch::tafel(vec![
            ("ordner", Self::text(&projekt.ordner.to_string_lossy())),
            ("arbeitskopie", Self::text(&self.ort(Ort::ARBEIT).join(&projekt.kennung).to_string_lossy())),
            ("berichte", Self::text(&self.ort(Ort::BERICHTE).to_string_lossy())),
            ("version", Self::text(&version)),
            ("crates", JsonWert::Liste(crates)),
            ("repo_url", Self::text(&projekt.repo().map_or_else(String::new, |repo| format!("https://github.com/{repo}")))),
        ])
    }

    fn freigaben(&self, liste: &[Projekt]) -> JsonWert {
        let stand = Stand::oeffnen(&self.ort(Ort::STAND));
        let mut aus = Vec::new();
        for projekt in liste {
            let eintrag = stand.projekt(&projekt.kennung);
            if !KiKasse::wahr(&eintrag) {
                continue;
            }
            let ablehnungen = match eintrag.feld("ablehnungen") {
                Some(JsonWert::Liste(ablehnungen)) => {
                    ablehnungen.iter().map(|ablehnung| Kostenbuch::tafel(vec![("grund", Self::oder(ablehnung, "grund", Self::text(""))), ("zeit", Self::zeit(ablehnung.feld("zeit")))])).collect()
                }
                _ => Vec::new(),
            };
            aus.push(Kostenbuch::tafel(vec![
                ("projekt", Self::text(&projekt.kennung)),
                ("titel", Self::text(&projekt.titel())),
                ("status", Self::oder(&eintrag, "status", Self::text(""))),
                ("version", Self::oder(&eintrag, "version", Self::text(""))),
                ("zweig", Self::oder(&eintrag, "zweig", Self::text(""))),
                ("url", Self::oder(&eintrag, "url", Self::text(""))),
                ("sha", Self::oder(&eintrag, "sha", Self::text(""))),
                ("titel_vorschlag", Self::oder(&eintrag, "titel", Self::text(""))),
                ("bericht", Self::oder(&eintrag, "bericht", Self::text(""))),
                ("meldung", Self::oder(&eintrag, "meldung", Self::text(""))),
                ("zeit", Self::zeit(eintrag.feld("zeit"))),
                ("ablehnungen", JsonWert::Liste(ablehnungen)),
            ]));
        }
        JsonWert::Liste(aus)
    }

    fn dienste(&self) -> JsonWert {
        let JsonWert::Liste(paare) = self.tower.dienste() else { return JsonWert::Liste(Vec::new()) };
        JsonWert::Liste(
            paare
                .iter()
                .map(|paar| {
                    let JsonWert::Liste(teile) = paar else { return JsonWert::Nichts };
                    let zustand = match teile.get(1) {
                        Some(JsonWert::Text(zustand)) if zustand == "active" => "an".to_owned(),
                        anders => Projektliste::wort(anders),
                    };
                    Kostenbuch::tafel(vec![("titel", Self::text(&Projektliste::wort(teile.first()))), ("zustand", Self::text(&zustand))])
                })
                .collect(),
        )
    }

    fn arbeit(&self) -> JsonWert {
        let JsonWert::Liste(eintraege) = self.tower.arbeit() else { return JsonWert::Liste(Vec::new()) };
        JsonWert::Liste(
            eintraege
                .iter()
                .map(|eintrag| Kostenbuch::tafel(vec![("was", Self::oder(eintrag, "was", Self::text(""))), ("seit", Self::text(&Self::dauer(Self::zahl(eintrag.feld("sekunden")))))]))
                .collect(),
        )
    }

    fn turm(&self, zahlen: &JsonWert, dienste: JsonWert) -> JsonWert {
        let zahl = |name: &str| Self::zahl(zahlen.feld(name));
        let kerne = zahlen.feld("kerne").filter(|kerne| KiKasse::wahr(kerne));
        let kernzahl = kerne.map_or(1.0, |kerne| Self::zahl(Some(kerne)));
        let last = Projektliste::wort(zahlen.feld("last"));
        let cpu = (last.parse::<f64>().unwrap_or(0.0) / kernzahl.max(1.0) * 100.0).round_ties_even().min(100.0) as i64;
        let neustart = Neustart::neu(&self.wurzel).zeit();
        let (ram_frei, ram_gesamt, daten_frei, daten_gesamt, ssd_frei, ssd_gesamt) =
            (zahl("ram_frei"), zahl("ram_gesamt"), zahl("daten_frei"), zahl("daten_gesamt"), zahl("ssd_frei"), zahl("ssd_gesamt"));
        let laeuft = Self::dauer(zahl("laeuft"));
        Kostenbuch::tafel(vec![
            ("laeuft", Self::text(&laeuft)),
            ("last", Self::text(&format!("{last} von {}", Projektliste::wort(zahlen.feld("kerne"))))),
            ("ram", Self::text(&format!("{} von {} frei", Self::gb(ram_frei), Self::gb(ram_gesamt)))),
            ("daten", Self::text(&format!("{} von {} frei", Self::gb(daten_frei), Self::gb(daten_gesamt)))),
            ("ssd", Self::text(&format!("{} frei", Self::gb(ssd_frei)))),
            ("dienste", dienste),
            (
                "messung",
                Kostenbuch::tafel(vec![
                    ("cpu", Self::ganz(cpu)),
                    ("kerne", Self::oder(zahlen, "kerne", JsonWert::Nichts)),
                    ("ram", Self::prozent(ram_frei, ram_gesamt)),
                    ("ram_text", Self::text(&format!("{} / {}", Self::menge(ram_gesamt - ram_frei), Self::menge(ram_gesamt)))),
                    ("temp", Self::oder(zahlen, "temp", JsonWert::Nichts)),
                    ("daten", Self::prozent(daten_frei, daten_gesamt)),
                    ("daten_text", Self::text(&format!("{} frei / {}", Self::menge(daten_frei), Self::menge(daten_gesamt)))),
                    ("ssd", Self::prozent(ssd_frei, ssd_gesamt)),
                    ("ssd_text", Self::text(&format!("{} frei / {}", Self::menge(ssd_frei), Self::menge(ssd_gesamt)))),
                    ("laeuft", Self::text(&laeuft)),
                ]),
            ),
            ("neustart", Self::text(&neustart.map_or_else(String::new, Uhr::text))),
            ("neustart_noetig", JsonWert::Wahrheit(self.ort("/run/reboot-required").exists())),
        ])
    }

    fn projekt(&self, projekt: &Projekt, liste: &Projektliste, zustand: &Zustand, console: &JsonWert, laeuft: bool, naechster: &str) -> JsonWert {
        let eintrag = JsonWert::Tafel(zustand.projekt(&projekt.kennung));
        let fehlt = projekt.broken();
        let kasse = KiKasse::oeffnen_nach(&self.kasse, &self.andere, &projekt.kennung, (self.jetzt)() as i64, liste);
        let buch = Kostenbuch::neu(Ort::KOSTENBUECHER.iter().map(|(_, datei)| self.ort(datei)).collect());
        let auftrag = eintrag.feld("auftrag");
        let warteschlange = Warteschlange::oeffnen(&self.ort(Ort::WARTESCHLANGE)).projekt(&projekt.kennung);
        let wege =
            Projektliste::WEGE.iter().find(|(weg, _)| matches!(projekt.eintrag.feld("gruendung").and_then(|gruendung| gruendung.feld("weg")), Some(JsonWert::Text(gewaehlt)) if gewaehlt == weg));
        Kostenbuch::tafel(vec![
            ("kennung", Self::text(&projekt.kennung)),
            ("titel", Self::text(&projekt.titel())),
            ("github", Self::text(projekt.repo().unwrap_or(""))),
            ("einrichtung", self.einrichtung(projekt)),
            ("kasse", self.kassenlage(&kasse, liste)),
            ("hochrechnung", buch.hochrechnung(&projekt.kennung, auftrag.unwrap_or(&JsonWert::Nichts)).unwrap_or(JsonWert::Nichts)),
            ("kostenbuch", buch.bericht(Some(&projekt.kennung))),
            ("budget", JsonWert::Komma(projekt.budget())),
            ("kosten", JsonWert::Komma(Projektliste::runden(kasse.monat_kosten(None)))),
            ("sperre", Self::text(&kasse.sperre(liste, console, false).unwrap_or_default())),
            ("ergebnis", Self::text(if fehlt.is_empty() { Self::ergebnis(&eintrag, laeuft) } else { "fehlt" })),
            ("hinweis", Self::text(&fehlt.join(", "))),
            ("letzter", Self::zeit(eintrag.feld("beginn"))),
            ("dauer", Self::text(&Self::dauer(Self::zahl(eintrag.feld("sekunden"))))),
            ("naechster", Self::text(if laeuft && naechster == Self::AUSGEFALLEN { "nach diesem Lauf" } else { naechster })),
            ("bericht", Self::oder(&eintrag, "bericht", Self::text(""))),
            ("ki_bericht", Self::oder(&eintrag, "ki_bericht", JsonWert::Nichts)),
            ("ki_offen", JsonWert::Wahrheit(eintrag.feld("ki_offen").is_some_and(KiKasse::wahr))),
            ("pruefungen", Self::pruefungen(projekt, &eintrag, laeuft)),
            ("auftrag", self.auftrag(auftrag, &projekt.kennung)),
            ("regeln", self.regeln(projekt)),
            ("moment", self.moment(projekt)),
            ("roadmap", self.roadmap(projekt)),
            ("sprache", Sprache::sicht(&projekt.ordner).unwrap_or(JsonWert::Nichts)),
            ("veroeffentlichung", Self::veroeffentlichung(&Stand::oeffnen(&self.ort(Ort::STAND)).projekt(&projekt.kennung))),
            ("vorschau", self.vorschau(&projekt.kennung)),
            ("gruendung", Self::text(wege.map_or("", |(_, titel)| titel))),
            (
                "erledigt",
                JsonWert::Liste(match eintrag.feld("erledigt") {
                    Some(JsonWert::Liste(erledigt)) => erledigt.iter().map(|auftrag| self.auftrag(Some(auftrag), "")).collect(),
                    _ => Vec::new(),
                }),
            ),
            (
                "warteschlange",
                JsonWert::Liste(
                    warteschlange
                        .iter()
                        .map(|posten| {
                            Kostenbuch::tafel(vec![
                                ("text", Self::text(&Self::kurz(posten.feld("text"), "", 300))),
                                ("zeit", Self::zeit(posten.feld("zeit"))),
                                ("ziel", Lauf::<Claude, Prozesse, Https>::ziel(posten.feld("ziel"))),
                            ])
                        })
                        .collect(),
                ),
            ),
        ])
    }

    fn status(&self, seite: &Path) -> Result<JsonWert, String> {
        let mut daten = self.lage()?;
        let mut tagebuch: Vec<JsonWert> = self.tagebuch().lesen(Self::TAGEBUCHZEILEN, Some(Self::TAGEBUCHARTEN)).iter().map(Self::notiz).collect();
        tagebuch.reverse();
        let gespraech = Gespraech::neu(self.tagebuch(), self.jetzt).verlauf(Self::GESPRAECHSZEILEN).iter().map(Self::notiz).collect();
        if let Some(ki) = daten.feld_mut("ki") {
            ki.setzen("verlauf", self.ki_verlauf());
        }
        let liste = Projektliste::oeffnen(&self.ort(Ort::PROJEKTLISTE));
        let anweisungen = Anweisungen::oeffnen(&self.ort(Ort::ANWEISUNGEN))
            .alle()
            .iter()
            .filter(|eintrag| matches!(eintrag, JsonWert::Tafel(_)))
            .map(|eintrag| {
                Kostenbuch::tafel(vec![("id", Self::oder(eintrag, "id", JsonWert::Nichts)), ("text", Self::oder(eintrag, "text", JsonWert::Nichts)), ("zeit", Self::zeit(eintrag.feld("zeit")))])
            })
            .collect();
        for (name, wert) in [
            ("fassung", Self::text(&self.fassung(seite))),
            ("tagebuch", JsonWert::Liste(tagebuch)),
            ("gespraech", JsonWert::Liste(gespraech)),
            ("tresor", self.tresorsicht(&liste)),
            ("gesamt", self.gesamtsicht(&liste)),
            ("anweisungen", JsonWert::Liste(anweisungen)),
        ] {
            daten.setzen(name, wert);
        }
        Ok(daten)
    }

    fn tagebuch(&self) -> Tagebuch {
        Tagebuch { ziel: None, quellen: Ort::TAGEBUECHER.iter().map(|(_, datei)| self.ort(datei)).collect() }
    }

    fn notiz(eintrag: &JsonWert) -> JsonWert {
        Kostenbuch::tafel(vec![
            ("zeit", Self::zeit(eintrag.feld("zeit"))),
            ("art", Self::oder(eintrag, "art", Self::text(""))),
            ("projekt", Self::oder(eintrag, "projekt", Self::text(""))),
            ("text", Self::oder(eintrag, "text", Self::text(""))),
        ])
    }

    fn fassung(&self, seite: &Path) -> String {
        self.fassung
            .get_or_init(|| {
                let mut summe = Sha256::new();
                for name in Self::FASSUNG {
                    match fs::read(seite.join(name)) {
                        Ok(inhalt) => summe.update(&inhalt),
                        Err(_) => summe.update(name.as_bytes()),
                    }
                }
                Secret::hex(&summe.finalize()).chars().take(Self::FASSUNGSLAENGE).collect()
            })
            .clone()
    }

    fn ki_verlauf(&self) -> JsonWert {
        let ordner =
            fs::read_dir(self.ort(Ort::BERICHTE)).ok().and_then(|eintraege| eintraege.flatten().filter(|eintrag| eintrag.path().join(Self::VERLAUF).is_file()).max_by_key(fs::DirEntry::file_name));
        let berichte = self.ort(Ort::BERICHTE);
        let gelesen = ordner.and_then(|ordner| Ort::lesen_unter(&ordner.path().join(Self::VERLAUF), &berichte).ok().map(|text| (ordner.file_name().to_string_lossy().into_owned(), text)));
        let Some((name, text)) = gelesen else {
            return Kostenbuch::tafel(vec![("name", Self::text("")), ("schritte", JsonWert::Liste(Vec::new()))]);
        };
        let zeilen = Tagebuch::zeilen(&text);
        let mut schritte: Vec<JsonWert> = zeilen[zeilen.len().saturating_sub(Self::VERLAUFSZEILEN)..]
            .iter()
            .filter_map(|zeile| match JsonLeser::lesen(zeile.as_bytes()) {
                Ok(eintrag @ JsonWert::Tafel(_)) => Some(Kostenbuch::tafel(vec![
                    ("zeit", Self::zeit(eintrag.feld("zeit"))),
                    ("modell", Self::text(&Projektliste::wort(eintrag.feld("modell")))),
                    ("art", Self::text(&Projektliste::wort(eintrag.feld("art")))),
                    ("text", Self::text(&Projektliste::wort(eintrag.feld("text")))),
                ])),
                _ => None,
            })
            .collect();
        schritte.reverse();
        Kostenbuch::tafel(vec![("name", Self::text(&name)), ("schritte", JsonWert::Liste(schritte))])
    }

    fn hinweis(wert: Option<&JsonWert>) -> &str {
        match wert.and_then(|wert| wert.feld("hinweis")) {
            Some(JsonWert::Text(hinweis)) => hinweis,
            _ => "",
        }
    }

    fn tresorsicht(&self, liste: &Projektliste) -> JsonWert {
        let stand = Tresor::<Https, Chown>::mit(self.wurzel.clone(), Https, Chown, self.jetzt).stand();
        let platz = |projekt: &str, art: &str| {
            let eintrag = stand.feld(&Tresor::<Https, Chown>::platz(projekt, art)).cloned().unwrap_or(JsonWert::Tafel(Vec::new()));
            let titel = Schluesselbrief::ARTEN.iter().find(|(name, _)| *name == art).map_or("", |(_, titel)| titel);
            Kostenbuch::tafel(vec![
                ("art", Self::text(art)),
                ("titel", Self::text(titel)),
                ("vorhanden", JsonWert::Wahrheit(KiKasse::wahr(&eintrag))),
                ("zeit", Self::zeit(eintrag.feld("zeit"))),
                ("ok", Self::oder(&eintrag, "ok", JsonWert::Nichts)),
                ("pruefung", Self::oder(&eintrag, "pruefung", Self::text(Self::SCHLUESSEL_FEHLT))),
            ])
        };
        let console = JsonWert::Tafel(JsonLeser::datei_tafel::<Self>(&self.ort(Ort::CONSOLE)).unwrap_or_default());
        let schluessel = |projekt: &str| Tresor::<Https, Chown>::platz(projekt, "anthropic-key");
        let mut besitzer = vec![(Self::text(Self::ALLGEMEIN), Self::hinweis(stand.feld(&schluessel(""))).to_owned())];
        besitzer.extend(liste.projekte().iter().map(|(kennung, eintrag)| (Self::oder(eintrag, "titel", JsonWert::Nichts), Self::hinweis(stand.feld(&schluessel(kennung))).to_owned())));
        let konsolenschluessel = match console.feld("schluessel") {
            Some(JsonWert::Liste(eintraege)) => eintraege
                .iter()
                .filter(|eintrag| {
                    matches!(eintrag, JsonWert::Tafel(_)) && (eintrag.feld("kosten").is_some_and(KiKasse::wahr) || matches!(eintrag.feld("status"), Some(JsonWert::Text(status)) if status == "active"))
                })
                .map(|eintrag| {
                    let gehoert = besitzer
                        .iter()
                        .find(|(_, hinweis)| !hinweis.is_empty() && Tresor::<Https, Chown>::gleich(hinweis, Self::hinweis(Some(eintrag))))
                        .map_or_else(|| Self::text(""), |(name, _)| name.clone());
                    Kostenbuch::tafel(vec![
                        ("name", Self::oder(eintrag, "name", Self::text(""))),
                        ("kosten", Self::oder(eintrag, "kosten", JsonWert::Komma(0.0))),
                        ("anfragen", Self::oder(eintrag, "anfragen", Self::ganz(0))),
                        ("gehoert", gehoert),
                    ])
                })
                .collect(),
            _ => Vec::new(),
        };
        Kostenbuch::tafel(vec![
            ("allgemein", JsonWert::Liste(Schluesselbrief::ALLGEMEIN.iter().map(|art| platz("", art)).collect())),
            (
                "projekte",
                JsonWert::Liste(
                    liste
                        .projekte()
                        .iter()
                        .map(|(kennung, eintrag)| {
                            Kostenbuch::tafel(vec![
                                ("kennung", Self::text(kennung)),
                                ("titel", Self::oder(eintrag, "titel", JsonWert::Nichts)),
                                ("github", Self::oder(eintrag, "github", JsonWert::Nichts)),
                                ("budget", Self::oder(eintrag, "budget", JsonWert::Nichts)),
                                ("schluessel", JsonWert::Liste(Schluesselbrief::PROJEKTARTEN.iter().map(|art| platz(kennung, art)).collect())),
                            ])
                        })
                        .collect(),
                ),
            ),
            ("chat_budget", JsonWert::Komma(liste.budget(Projektliste::CHAT))),
            (
                "console",
                Kostenbuch::tafel(vec![
                    ("zeit", Self::zeit(console.feld("zeit"))),
                    ("fehler", Self::oder(&console, "fehler", Self::text(""))),
                    ("stand", Self::text(&Self::kurz(console.feld("stand"), "", Self::CONSOLE_STAND).replace('T', " "))),
                    ("gesamt", Self::oder(&console, "gesamt", JsonWert::Nichts)),
                    ("anfragen", Self::oder(&console, "anfragen", JsonWert::Nichts)),
                    ("heute", Self::oder(&console, "heute", JsonWert::Nichts)),
                    ("vormonat", Self::oder(&console, "vormonat", JsonWert::Nichts)),
                    ("modelle", Self::oder(&console, "modelle", JsonWert::Liste(Vec::new()))),
                    ("schluessel", JsonWert::Liste(konsolenschluessel)),
                    ("bereiche", Self::oder(&console, "bereiche", JsonWert::Liste(Vec::new()))),
                    ("tower", Self::oder(&console, "tower", JsonWert::Nichts)),
                ]),
            ),
        ])
    }

    fn betrag(zahl: f64, ganz: bool) -> JsonWert {
        if ganz { Self::ganz(zahl.round() as i64) } else { JsonWert::Komma(Projektliste::runden(zahl)) }
    }

    fn gesamtsicht(&self, liste: &Projektliste) -> JsonWert {
        let kasse = KiKasse::oeffnen_nach(&self.kasse, &self.andere, Projektliste::CHAT, (self.jetzt)() as i64, liste);
        let console = JsonLeser::datei_tafel::<Self>(&self.ort(Ort::CONSOLE)).map_or_else(|| Kostenbuch::tafel(vec![("fehler", Self::text(Self::CONSOLE_FEHLT))]), JsonWert::Tafel);
        let summe = kasse.gesamt();
        let verbraucht = kasse.echt(&console);
        let echt = verbraucht > summe;
        let tower = console.feld("tower").filter(|tower| KiKasse::wahr(tower));
        let ganz = if echt {
            matches!(tower.and_then(|tower| tower.feld("kosten")), Some(JsonWert::Ganz(_)))
        } else {
            kasse.kassen().all(|daten| match daten.feld("konten") {
                Some(JsonWert::Tafel(konten)) => konten.iter().all(|(_, konto)| matches!(konto.feld("kosten"), Some(JsonWert::Ganz(_)))),
                _ => true,
            })
        };
        let stand = console.feld("stand").filter(|stand| KiKasse::wahr(stand)).map(|stand| Self::iso(&Projektliste::wort(Some(stand))).map_or_else(|| Uhr::LEER.to_owned(), Uhr::text));
        let bis = stand.as_deref().map_or(String::new(), |text| text.chars().skip(text.chars().count().saturating_sub(Self::UHRZEIT)).collect());
        let anteile = kasse.anteile().into_iter().map(|(modell, anteil)| (modell, JsonWert::Komma(anteil))).collect();
        let quoten = Modelltafel::QUOTEN.iter().map(|(modell, quote)| ((*modell).to_owned(), Self::ganz(*quote))).collect();
        let bauten = kasse.bauten().iter().map(|(_, zahl)| *zahl).fold(0_i64, i64::saturating_add);
        let (tag, uhrzeit, _) = liste.abrechnung();
        let (beginn, ende) = kasse.zeitraum();
        let buch = Kostenbuch::neu(Ort::KOSTENBUECHER.iter().map(|(_, datei)| self.ort(datei)).collect());
        Kostenbuch::tafel(vec![
            ("budget", JsonWert::Komma(Projektliste::runden(liste.gesamt()))),
            ("reserviert", if liste.projekte().is_empty() { Self::ganz(0) } else { JsonWert::Komma(liste.reserviert(None)) }),
            ("frei", JsonWert::Komma(liste.frei(None))),
            ("verbraucht", Self::betrag(verbraucht, ganz)),
            ("rest", JsonWert::Komma(Projektliste::runden((liste.gesamt() - verbraucht).max(0.0)))),
            ("quelle", Self::text(if echt { "Console" } else { "Tower" })),
            ("stand", Self::text(&if echt && let Some(stand) = &stand { stand.clone() } else { Uhr::text((self.jetzt)()) })),
            (
                "console",
                Kostenbuch::tafel(vec![
                    ("ok", JsonWert::Wahrheit(!console.feld("fehler").is_some_and(KiKasse::wahr))),
                    ("fehler", Self::text(&Self::kurz(console.feld("fehler"), "", Self::CONSOLE_FEHLER))),
                    ("kosten", tower.and_then(|tower| tower.feld("kosten")).cloned().unwrap_or(JsonWert::Nichts)),
                    ("bereich", tower.and_then(|tower| tower.feld("name")).cloned().unwrap_or_else(|| Self::text(""))),
                    ("bis", Self::text(&bis)),
                    ("abgefragt", Self::zeit(console.feld("zeit"))),
                ]),
            ),
            ("modelle", Kostenbuch::tafel(vec![("anteile", JsonWert::Tafel(anteile)), ("ziel", JsonWert::Tafel(quoten)), ("bauten", Self::ganz(bauten))])),
            ("kostenbuch", buch.bericht(None)),
            ("abrechnung", Kostenbuch::tafel(vec![("tag", Self::ganz(tag)), ("uhrzeit", Self::text(&uhrzeit))])),
            ("beginn", Self::text(&beginn)),
            ("ende", Self::text(&ende)),
        ])
    }

    fn bericht(&self, name: &str) -> Result<Option<JsonWert>, String> {
        let berichte = self.ort(Ort::BERICHTE);
        let ordner = berichte.join(name);
        if !ordner.is_dir() {
            return Ok(None);
        }
        let mut paare = vec![("name".to_owned(), Self::text(name))];
        for (feld, datei) in Self::BERICHTSDATEIEN {
            let pfad = ordner.join(datei);
            let inhalt = if pfad.is_file() { Ort::lesen_unter(&pfad, &berichte).map_err(|fehler| format!("{}: {fehler}", pfad.display()))? } else { String::new() };
            paare.push(((*feld).to_owned(), Self::text(&inhalt.replace("\r\n", "\n").replace('\r', "\n"))));
        }
        Ok(Some(JsonWert::Tafel(paare)))
    }

    fn lage(&self) -> Result<JsonWert, String> {
        let jetzt = (self.jetzt)();
        let zahlen = self.tower.zahlen()?;
        let dienste = self.dienste();
        let zustand = Zustand::oeffnen(&self.ort(Ort::ZUSTAND));
        let liste = Projektliste::oeffnen(&self.ort(Ort::PROJEKTLISTE));
        let console = JsonWert::Tafel(JsonLeser::datei_tafel::<Self>(&self.ort(Ort::CONSOLE)).unwrap_or_default());
        let naechster = Uhr::text(self.tower.naechster_lauf().unwrap_or(0.0));
        let arbeit = self.arbeit();
        let laeuft = matches!(&arbeit, JsonWert::Liste(eintraege) if eintraege.iter().any(|eintrag| matches!(eintrag.feld("was"), Some(JsonWert::Text(was)) if was.starts_with("Prüflauf"))));
        let programm = Path::new(Ort::PROGRAMM).join("werft");
        let projekte: Vec<Projekt> = liste.projekte().iter().map(|(kennung, _)| Projekt::aus(&liste, kennung, &self.ort(Ort::PROJEKTE), &self.ort(Ort::REGELN), programm.clone())).collect();
        let sichten: Vec<JsonWert> = projekte.iter().map(|projekt| self.projekt(projekt, &liste, &zustand, &console, laeuft, &naechster)).collect();
        let chat = KiKasse::oeffnen_nach(&self.kasse, &self.andere, Projektliste::CHAT, jetzt as i64, &liste);
        let heute = chat.tag();
        let (mut tag, mut reparaturen) = (Vec::new(), 0_i64);
        for kasse in chat.kassen() {
            let Some(JsonWert::Tafel(konten)) = kasse.feld("konten") else { continue };
            for (_, konto) in konten {
                tag.push(KiKasse::zahl(konto.feld("tage").and_then(|tage| tage.feld(&heute))));
                reparaturen += KiKasse::zahl(konto.feld("reparaturen").and_then(|zaehler| zaehler.feld(&heute))) as i64;
            }
        }
        let budget = projekte.iter().map(Projekt::budget).sum::<f64>() + chat.budget(&liste);
        let sperre = chat.sperre(&liste, &console, false);
        let zustand_ki = if !self.schluessel.is_file() {
            "fehlt"
        } else if sperre.is_some() {
            "wartet"
        } else {
            "an"
        };
        let mut berichte: Vec<String> =
            fs::read_dir(self.ort(Ort::BERICHTE)).map(|eintraege| eintraege.flatten().map(|eintrag| eintrag.file_name().to_string_lossy().into_owned()).collect()).unwrap_or_default();
        berichte.sort_by(|links, rechts| rechts.cmp(links));
        berichte.truncate(Self::BERICHTE);
        Ok(Kostenbuch::tafel(vec![
            ("stand", Self::text(&Uhr::text(jetzt))),
            ("tower", self.turm(&zahlen, dienste)),
            ("projekte", JsonWert::Liste(sichten)),
            ("freigaben", self.freigaben(&projekte)),
            (
                "ki",
                Kostenbuch::tafel(vec![
                    ("monat", Self::text(&format!("{} $ von {budget:.0} $", Self::geld(chat.gesamt())))),
                    ("heute", Self::text(&format!("{} $", Self::geld(KiKasse::summe(tag.into_iter()))))),
                    ("reparaturen", Self::text(&format!("{reparaturen} heute, ohne Grenze"))),
                    ("chat", Self::text(&format!("{} $ von {:.0} $", Self::geld(chat.monat_kosten(None)), chat.budget(&liste)))),
                    ("zustand", Self::text(zustand_ki)),
                    ("grund", Self::text(&sperre.unwrap_or_default())),
                    ("berichte", JsonWert::Liste(berichte.iter().map(|name| Self::text(name)).collect())),
                    ("arbeitet_gerade", arbeit),
                ]),
            ),
        ]))
    }
}

pub(crate) type Messer = Arc<dyn Fn() -> Result<String, String> + Send + Sync>;

pub(crate) struct PulsZustand {
    stand: u64,
    abdruck: Option<String>,
    hoerer: usize,
    schlaegt: bool,
}

pub(crate) struct Puls {
    messen: Messer,
    takt: Duration,
    herzschlag: Duration,
    grenze: usize,
    zustand: Mutex<PulsZustand>,
    aenderung: tokio::sync::Notify,
}

impl Part for Puls {
    type Level = Tier<5>;
    const NAME: &'static str = "Puls";
    const RULES: &'static [Rule<Self>] = &[
        Rule { text: "Der Takt ist nicht null", holds: |puls| !puls.takt.is_zero() },
        Rule { text: "Der Herzschlag ist nicht kürzer als der Takt", holds: |puls| puls.herzschlag >= puls.takt },
        Rule { text: "Mindestens ein Hörer ist zugelassen", holds: |puls| puls.grenze > 0 },
    ];
}

impl Interface for Puls {}

pub(crate) struct Hoerer {
    puls: Arc<Puls>,
}

impl Drop for Hoerer {
    fn drop(&mut self) {
        self.puls.abmelden();
    }
}

impl Puls {
    const TAKT: Duration = Duration::from_secs(2);
    const HERZSCHLAG: Duration = Duration::from_secs(20);
    const GRENZE: usize = 16;
    const NEUANFRAGE: &'static [u8] = b"retry: 3000\n\n";
    const PULS: &'static [u8] = b": puls\n\n";
    const BESETZT: &'static str = "Zu viele Live-Verbindungen.";

    fn neu(messen: Messer) -> Arc<Self> {
        Self::mit_zeiten(messen, Self::TAKT, Self::HERZSCHLAG, Self::GRENZE)
    }

    fn mit_zeiten(messen: Messer, takt: Duration, herzschlag: Duration, grenze: usize) -> Arc<Self> {
        Arc::new(Self { messen, takt, herzschlag, grenze, zustand: Mutex::new(PulsZustand { stand: 0, abdruck: None, hoerer: 0, schlaegt: false }), aenderung: tokio::sync::Notify::new() })
    }

    fn sperre(&self) -> MutexGuard<'_, PulsZustand> {
        self.zustand.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn sortiert(wert: &JsonWert) -> JsonWert {
        match wert {
            JsonWert::Liste(liste) => JsonWert::Liste(liste.iter().map(Self::sortiert).collect()),
            JsonWert::Tafel(paare) => {
                let mut paare: Vec<(String, JsonWert)> = paare.iter().map(|(name, inhalt)| (name.clone(), Self::sortiert(inhalt))).collect();
                paare.sort_by(|links, rechts| links.0.cmp(&rechts.0));
                JsonWert::Tafel(paare)
            }
            anderes => anderes.clone(),
        }
    }

    fn abdruck(daten: &JsonWert) -> String {
        let JsonWert::Tafel(paare) = daten else { return Secret::digest(&JsonSchreiber::ZEILE.text(&Self::sortiert(daten))) };
        let mut kurz = Vec::new();
        for (name, wert) in paare {
            match name.as_str() {
                "stand" => {}
                "tower" => kurz.push((name.clone(), wert.feld("dienste").cloned().unwrap_or(JsonWert::Nichts))),
                "ki" => {
                    let mut ki = wert.clone();
                    if let Some(JsonWert::Liste(arbeiten)) = wert.feld("arbeitet_gerade") {
                        ki.setzen("arbeitet_gerade", JsonWert::Liste(arbeiten.iter().map(|arbeit| arbeit.feld("was").cloned().unwrap_or(JsonWert::Nichts)).collect()));
                    }
                    kurz.push((name.clone(), ki));
                }
                _ => kurz.push((name.clone(), wert.clone())),
            }
        }
        Secret::digest(&JsonSchreiber::ZEILE.text(&Self::sortiert(&JsonWert::Tafel(kurz))))
    }

    fn anmelden(self: &Arc<Self>) -> Option<Hoerer> {
        let starten = {
            let mut zustand = self.sperre();
            if zustand.hoerer >= self.grenze {
                return None;
            }
            zustand.hoerer += 1;
            !std::mem::replace(&mut zustand.schlaegt, true)
        };
        if starten {
            tokio::spawn(Arc::clone(self).schlagen());
        }
        Some(Hoerer { puls: Arc::clone(self) })
    }

    fn abmelden(&self) {
        let mut zustand = self.sperre();
        zustand.hoerer = zustand.hoerer.saturating_sub(1);
    }

    async fn schlagen(self: Arc<Self>) {
        loop {
            {
                let mut zustand = self.sperre();
                if zustand.hoerer == 0 {
                    zustand.schlaegt = false;
                    return;
                }
            }
            let messen = Arc::clone(&self.messen);
            let abdruck = match tokio::task::spawn_blocking(move || messen()).await {
                Ok(Ok(abdruck)) => Some(abdruck),
                Ok(Err(fehler)) => {
                    Self::log("messen", &[("ergebnis", &fehler)]);
                    None
                }
                Err(fehler) => {
                    Self::log("messen", &[("ergebnis", &fehler.to_string())]);
                    None
                }
            };
            if let Some(abdruck) = abdruck {
                let geaendert = {
                    let mut zustand = self.sperre();
                    let anders = zustand.abdruck.as_ref() != Some(&abdruck);
                    if anders {
                        zustand.abdruck = Some(abdruck);
                        zustand.stand += 1;
                    }
                    anders
                };
                if geaendert {
                    self.aenderung.notify_waiters();
                }
            }
            tokio::time::sleep(self.takt).await;
        }
    }

    async fn warten(&self, alt: Option<u64>) -> u64 {
        let ende = tokio::time::Instant::now() + self.herzschlag;
        loop {
            let benachrichtigt = self.aenderung.notified();
            tokio::pin!(benachrichtigt);
            benachrichtigt.as_mut().enable();
            {
                let zustand = self.sperre();
                if zustand.abdruck.is_some() && Some(zustand.stand) != alt {
                    return zustand.stand;
                }
            }
            if tokio::time::timeout_at(ende, benachrichtigt).await.is_err() {
                return self.sperre().stand;
            }
        }
    }

    fn lauschen(self: &Arc<Self>) -> Option<Body> {
        let hoerer = self.anmelden()?;
        let strom = futures_util::stream::unfold((hoerer, None::<u64>, false), |(hoerer, stand, begonnen)| async move {
            if !begonnen {
                return Some((Ok::<Bytes, std::convert::Infallible>(Bytes::from_static(Self::NEUANFRAGE)), (hoerer, stand, true)));
            }
            let neu = hoerer.puls.warten(stand).await;
            let teil = if Some(neu) == stand { Bytes::from_static(Self::PULS) } else { Bytes::from(format!("event: neu\ndata: {neu}\n\n")) };
            Some((Ok(teil), (hoerer, Some(neu), true)))
        });
        Some(Body::from_stream(strom))
    }
}

pub(crate) struct Herkunft {
    tower: Vec<String>,
    herkunft: String,
    oeffentlich: Option<String>,
    einstellungen: Einstellungen,
}

impl Part for Herkunft {
    type Level = Tier<5>;
    const NAME: &'static str = "Herkunft";
    const RULES: &'static [Rule<Self>] = &[
        Rule { text: "Die Herkunft ist eine https-Adresse", holds: |herkunft| herkunft.herkunft.starts_with("https://") && herkunft.herkunft.len() > "https://".len() },
        Rule { text: "Die Tower-Adressen enthalten die eigene Adresse", holds: |herkunft| herkunft.tower.len() == Herkunft::TOWER.len() + 1 },
        Rule {
            text: "Die öffentliche Herkunft ist eine https-Adresse ohne Pfad",
            holds: |herkunft| herkunft.oeffentlich.as_deref().is_none_or(|text| Einstellungen::herkunft(text).as_deref() == Some(text)),
        },
    ];
}

impl Interface for Herkunft {}

impl Herkunft {
    const TOWER: &'static [&'static str] = &["127.0.0.1", "::1"];
    const GROESSE: i64 = 131_072;
    const FRIST: Duration = Duration::from_secs(30);
    const NUR_EIGENES_NETZ: &'static str = "Nur aus dem eigenen Netz erlaubt.";
    const FREMDE_HERKUNFT: &'static str = "Fremde Herkunft abgelehnt.";
    const NUR_JSON: &'static str = "Nur JSON.";
    const ZU_GROSS: &'static str = "Die Anfrage ist zu groß.";
    const UNLESBAR: &'static str = "Unlesbare Anfrage.";
    const JSON: &'static str = "application/json";
    const GLEICHE_HERKUNFT: &'static str = "same-origin";

    fn aus(einstellungen: Einstellungen) -> Self {
        let adresse = Projektliste::wort(einstellungen.wert("adresse"));
        let tower = Self::TOWER.iter().map(|eigene| (*eigene).to_owned()).chain([adresse.clone()]).collect();
        Self { tower, herkunft: format!("https://{adresse}"), oeffentlich: einstellungen.oeffentlich(), einstellungen }
    }

    fn erlaubt(&self, kopf: &HeaderMap) -> Option<&str> {
        let herkunft = Self::kopf(kopf, header::ORIGIN)?;
        [Some(self.herkunft.as_str()), self.oeffentlich.as_deref()].into_iter().flatten().find(|erlaubt| *erlaubt == herkunft)
    }

    fn kopf(kopf: &HeaderMap, name: impl header::AsHeaderName) -> Option<&str> {
        kopf.get(name).and_then(|wert| wert.to_str().ok())
    }

    fn pruefen(&self, adresse: &str, kopf: &HeaderMap) -> Option<Teile> {
        if self.tower.iter().any(|eigene| eigene == adresse) || !self.einstellungen.im_netz(adresse) {
            Self::log("herkunft", &[("adresse", adresse), ("ergebnis", "abgelehnt: Adresse nicht im eigenen Netz")]);
            return Some(Seite::fehlerteile(StatusCode::FORBIDDEN, "forbidden", Self::NUR_EIGENES_NETZ));
        }
        let origin = Self::kopf(kopf, header::ORIGIN).unwrap_or(Log::LEER);
        let erlaubt = self.erlaubt(kopf);
        if erlaubt.is_none() || kopf.get("sec-fetch-site").is_some_and(|wert| wert.to_str().ok() != Some(Self::GLEICHE_HERKUNFT)) {
            Self::log("herkunft", &[("adresse", adresse), ("origin", origin), ("ergebnis", "abgelehnt: fremde Herkunft")]);
            return Some(Seite::fehlerteile(StatusCode::FORBIDDEN, "forbidden", Self::FREMDE_HERKUNFT));
        }
        let art = if self.oeffentlich.as_deref() == erlaubt && erlaubt != Some(self.herkunft.as_str()) { "öffentliche Adresse" } else { "eigene Adresse" };
        Self::log("herkunft", &[("adresse", adresse), ("origin", origin), ("ergebnis", &format!("erlaubt: {art}"))]);
        if !Self::kopf(kopf, header::CONTENT_TYPE).is_some_and(|typ| typ.starts_with(Self::JSON)) {
            return Some(Seite::fehlerteile(StatusCode::UNSUPPORTED_MEDIA_TYPE, "type", Self::NUR_JSON));
        }
        None
    }

    fn laenge(kopf: &HeaderMap) -> i64 {
        match kopf.get(header::CONTENT_LENGTH) {
            None => 0,
            Some(wert) => match wert.to_str().map(str::trim) {
                Ok("") => 0,
                Ok(text) => text.parse().unwrap_or(-1),
                Err(_) => -1,
            },
        }
    }

    async fn inhalt(&self, kopf: &HeaderMap, koerper: Body) -> Result<JsonWert, Teile> {
        let laenge = Self::laenge(kopf);
        if !(1..=Self::GROESSE).contains(&laenge) {
            return Err(Seite::fehlerteile(StatusCode::PAYLOAD_TOO_LARGE, "too_large", Self::ZU_GROSS));
        }
        let unlesbar = || Seite::fehlerteile(StatusCode::BAD_REQUEST, "format", Self::UNLESBAR);
        let grenze = usize::try_from(laenge).map_err(|_| unlesbar())?;
        let roh = match tokio::time::timeout(Self::FRIST, axum::body::to_bytes(koerper, grenze)).await {
            Ok(Ok(roh)) => roh,
            Ok(Err(fehler)) => {
                Self::log("koerper", &[("ergebnis", &fehler.to_string())]);
                return Err(unlesbar());
            }
            Err(_) => {
                Self::log("koerper", &[("ergebnis", "Zeitlimit beim Lesen der Anfrage")]);
                return Err(unlesbar());
            }
        };
        match JsonLeser::lesen_anfrage(&roh) {
            Ok(daten @ JsonWert::Tafel(_)) => Ok(daten),
            _ => Err(unlesbar()),
        }
    }
}

pub(crate) type Chatweg = Arc<dyn Fn(&Gespraech, &str, &str, &[(String, String)], &mut Kassenlage) -> Result<JsonWert, String> + Send + Sync>;

pub(crate) type Helferweg = Arc<dyn Fn(&Projekt, &str, &str, &mut Kassenlage) -> Result<JsonWert, String> + Send + Sync>;

pub(crate) type Pruefweg = Arc<dyn Fn(&str, &str, &str) -> (Option<bool>, String) + Send + Sync>;

pub(crate) type Paketweg = Arc<dyn Fn(&str, &str) -> Result<Vec<(String, String)>, String> + Send + Sync>;

pub(crate) struct Dienste {
    chat: Chatweg,
    helfen: Helferweg,
    pruefen: Pruefweg,
    pakete: Paketweg,
    lage: Lieferant,
    frist: Duration,
}

parts!(Interface = 5: Dienste);

impl Dienste {
    const FRIST: Duration = Duration::from_secs(30);

    fn fuer(ort: &Ort, lage: Lieferant) -> Self {
        Self::mit(ort.wurzel().to_path_buf(), KiHilfe::neu(ort), Arc::new(Https), lage, Self::FRIST)
    }

    fn mit<K, P, A>(wurzel: PathBuf, ki: KiHilfe<K, P>, anfrage: Arc<A>, lage: Lieferant, frist: Duration) -> Self
    where
        K: Ki + Send + Sync,
        P: Prozess + Clone + Send + Sync,
        A: Anfrage + Send + Sync,
    {
        let ki = Arc::new(ki);
        let geteilt = Geteilt(anfrage);
        let tresor = Tresor::mit(wurzel, geteilt.clone(), Chown, Uhr::jetzt);
        let crates = Crates::mit(geteilt.clone(), Uhr::jetzt);
        let chat_ki = Arc::clone(&ki);
        let helfer_ki = Arc::clone(&ki);
        let chat: Chatweg =
            Arc::new(move |gespraech: &Gespraech, frage: &str, lage: &str, arbeit: &[(String, String)], kassen: &mut Kassenlage| gespraech.fragen(&chat_ki, frage, lage, arbeit, kassen));
        let helfen: Helferweg = Arc::new(move |projekt: &Projekt, frage: &str, verlauf: &str, kassen: &mut Kassenlage| RegelHelfer.helfen(&helfer_ki, projekt, frage, verlauf, kassen));
        let pruefen: Pruefweg = Arc::new(move |art: &str, wert: &str, repo: &str| tresor.vorpruefen(art, wert, repo));
        let pakete: Paketweg = Arc::new(move |repo: &str, wert: &str| Annahme::pakete(&GitHub::mit(repo, Some(wert), geteilt.clone()), &crates));
        Self { chat, helfen, pruefen, pakete, lage, frist }
    }
}

pub(crate) struct Annahme {
    wurzel: PathBuf,
    tagebuch: Tagebuch,
    jetzt: fn() -> f64,
    dienste: Option<Dienste>,
}

impl Part for Annahme {
    type Level = Tier<5>;
    const NAME: &'static str = "Annahme";
    const RULES: &'static [Rule<Self>] = &[Rule { text: "Die Wurzel der Annahme ist ein Ordner", holds: |annahme| annahme.wurzel.is_dir() }];
}

impl Interface for Annahme {}

pub(crate) type Ergebnis = Result<Teile, String>;

impl Annahme {
    const BEFEHLE: &'static [(&'static str, &'static str)] = &[
        ("/api/aktion", "ki.aktion"),
        ("/api/chat/neu", "ki.neu"),
        ("/api/auftrag", "auftrag.geben"),
        ("/api/auftrag/abbrechen", "auftrag.abbrechen"),
        ("/api/regeln", "regeln.verbessern"),
        ("/api/regeln/uebernehmen", "regeln.uebernehmen"),
        ("/api/regeln/verwerfen", "regeln.verwerfen"),
        ("/api/regeln/speichern", "regeln.speichern"),
        ("/api/regeln/auslagern", "regeln.auslagern"),
        ("/api/regeln/ordnen", "regeln.ordnen"),
        ("/api/moment", "moment.aufnehmen"),
        ("/api/auftrag/bauen", "auftrag.bauen"),
        ("/api/auftrag/verwerfen", "auftrag.verwerfen"),
        ("/api/roadmap", "roadmap.pflegen"),
        ("/api/chronik", "chronik.einrichten"),
        ("/api/anweisung", "anweisung.merken"),
        ("/api/anweisung/loeschen", "anweisung.loeschen"),
        ("/api/entscheidung", "freigabe.entscheiden"),
        ("/api/chat", "ki.fragen"),
        ("/api/regeln/helfer", "regeln.helfen"),
        ("/api/tresor", "tresor.hineinlegen"),
        ("/api/projekt", "projekt.anlegen"),
        ("/api/projekt/entfernen", "projekt.entfernen"),
        ("/api/projekt/pruefen", "projekt.pruefen"),
        ("/api/projekt/aendern", "projekt.aendern"),
        ("/api/budget", "kasse.budget"),
    ];
    const CHAT_OHNE: &'static [&'static str] = &["regeln", "einrichtung", "moment", "roadmap", "erledigt", "kostenbuch"];
    const PAKETE: usize = 8;
    const MITGLIED: usize = 100;
    const WARTEN: Duration = Duration::from_millis(500);
    const VERLAUF: usize = 6;
    const VERLAUFSTEXT: usize = 500;
    const TITEL_LAENGE: std::ops::RangeInclusive<usize> = 2..=40;
    const BUDGET_FALSCH: &'static str = "Das Budget liegt zwischen 1 und 10000 $.";
    const TEILUNGSTEXTE: &'static [(&'static str, &'static str)] = &[("tag", ", täglich geteilt"), ("woche", ", wöchentlich geteilt"), ("monat", ", frei im Monat")];
    const UNGEKLAPPT: &'static str = "Das hat nicht geklappt. Details im Protokoll.";
    const KEIN_PROJEKT: &'static str = "Dieses Projekt gibt es nicht.";
    const KEINE_ANFRAGE: &'static str = "Diese Anfrage gibt es nicht.";
    const REGELARTEN: &'static [(&'static str, &'static str)] = &[
        ("regeln", "du lässt die CLAUDE.md von Sonnet prüfen und ins Tower-System einsortieren"),
        ("regeln-uebernehmen", "du übernimmst die neue CLAUDE.md"),
        ("regeln-verwerfen", "du verwirfst den Vorschlag für die CLAUDE.md"),
        ("regeln-speichern", "du speicherst deine bearbeitete CLAUDE.md"),
        ("regeln-auslagern", "du nimmst die CLAUDE.md aus GitHub, sie liegt nur noch auf dem Tower"),
        ("regeln-ordnen", ""),
    ];
    const EINFACHE: &'static [(&'static str, &'static str)] = &[("roadmap", "du lässt die Roadmap neu einschätzen"), ("chronik", "du legst den CHANGELOG auf GitHub an")];
    const ORDNEN_ANFANG: &'static str = "Baue die CLAUDE.md in das feste Tower-System um. Sie hat danach genau diese Abschnitte in dieser Reihenfolge, jeweils als Überschrift mit ##: ";
    const ORDNEN_ENDE: &'static str = ". Jede Regel ist eine eigene Zeile mit \"- \" am Anfang, ein klarer Satz. Behalte jede bestehende Regel und jede Wächter-Angabe, sortiere sie nur in den passenden Kasten, fasse doppelte zusammen. Nichts erfinden.";
    const AUFTRAG: std::ops::RangeInclusive<usize> = 10..=2000;
    const HINWEIS: usize = 2000;
    const REGELN_MINDEST: usize = 20;
    const VORSCHAU: usize = 160;

    fn tagebuch_fuer(ort: &Ort) -> Tagebuch {
        let unter = |datei: &Path| ort.wurzel().join(datei.strip_prefix("/").unwrap_or(datei));
        Tagebuch { ziel: ort.tagebuch().map(unter), quellen: Ort::TAGEBUECHER.iter().map(|(_, datei)| unter(Path::new(datei))).collect() }
    }

    fn fuer(ort: &Ort) -> Self {
        Self::mit(ort.wurzel().to_path_buf(), Self::tagebuch_fuer(ort), Uhr::jetzt)
    }

    fn mit(wurzel: PathBuf, tagebuch: Tagebuch, jetzt: fn() -> f64) -> Self {
        Self { wurzel, tagebuch, jetzt, dienste: None }
    }

    fn mit_diensten(mut self, dienste: Dienste) -> Self {
        self.dienste = Some(dienste);
        self
    }

    fn befehl(pfad: &str) -> Option<&'static str> {
        Self::BEFEHLE.iter().find(|(url, _)| *url == pfad).map(|(_, befehl)| *befehl)
    }

    fn ort(&self, fest: &str) -> PathBuf {
        self.wurzel.join(fest.trim_start_matches('/'))
    }

    fn problem(status: StatusCode, code: &str, text: &str) -> Ergebnis {
        Ok(Seite::fehlerteile(status, code, text))
    }

    fn ungueltig(text: &str) -> Ergebnis {
        Self::problem(StatusCode::UNPROCESSABLE_ENTITY, "invalid", text)
    }

    fn belegt(text: &str) -> Ergebnis {
        Self::problem(StatusCode::CONFLICT, "busy", text)
    }

    fn antwort(wert: &JsonWert) -> Ergebnis {
        Ok((StatusCode::OK, Seite::JSON, JsonSchreiber::ZEILE.text(wert).into_bytes(), Seite::API_CACHE))
    }

    fn erledigt() -> Ergebnis {
        Self::antwort(&Auswertung::tafel(vec![("ok", JsonWert::Wahrheit(true))]))
    }

    fn wort(daten: &JsonWert, name: &str) -> String {
        daten.feld(name).filter(|wert| KiKasse::wahr(wert)).map(|wert| Projektliste::wort(Some(wert))).unwrap_or_default()
    }

    fn gestrichen(daten: &JsonWert, name: &str) -> String {
        Auswertung::gestrichen(&Self::wort(daten, name))
    }

    fn text(wert: &str) -> JsonWert {
        JsonWert::Text(wert.to_owned())
    }

    fn anfang(text: &str, zeichen: usize) -> String {
        text.chars().take(zeichen).collect()
    }

    fn bekannt(&self, kennung: &str) -> bool {
        Projektliste::kennung_passt(kennung) && Projektliste::oeffnen(&self.ort(Ort::PROJEKTLISTE)).eintrag(kennung).is_some()
    }

    fn auftrag(&self, kennung: &str) -> JsonWert {
        let eintrag = JsonWert::Tafel(Zustand::oeffnen(&self.ort(Ort::ZUSTAND)).projekt(kennung));
        eintrag.feld("auftrag").filter(|auftrag| matches!(auftrag, JsonWert::Tafel(_))).cloned().unwrap_or(JsonWert::Tafel(Vec::new()))
    }

    fn status(auftrag: &JsonWert) -> Option<String> {
        match auftrag.feld("status") {
            Some(JsonWert::Text(status)) => Some(status.clone()),
            _ => None,
        }
    }

    fn einwerfen(&self, ordner: &str, felder: Vec<(&str, JsonWert)>) -> Result<(), String> {
        self.einwerfen_brief(ordner, &Auswertung::tafel(felder))
    }

    fn notieren(&self, art: &str, text: &str, projekt: &str) -> Result<(), String> {
        self.tagebuch.eintragen((self.jetzt)(), art, text, projekt).map_err(|fehler| format!("Tagebuch nicht geschrieben: {fehler}"))
    }

    fn wunsch(&self, felder: Vec<(&str, JsonWert)>, text: &str, kennung: &str) -> Ergebnis {
        self.einwerfen(Ort::WUENSCHE, felder)?;
        self.notieren("entscheidung", text, kennung)?;
        Self::erledigt()
    }

    fn ausfuehren(&self, befehl: &str, daten: &JsonWert) -> Ergebnis {
        match befehl {
            "auftrag.geben" => self.geben(daten),
            "auftrag.abbrechen" => self.abbrechen(daten),
            "auftrag.bauen" | "auftrag.verwerfen" => self.entscheiden(daten),
            "regeln.verbessern" | "regeln.uebernehmen" | "regeln.verwerfen" | "regeln.speichern" | "regeln.auslagern" | "regeln.ordnen" => self.regeln(daten),
            "moment.aufnehmen" => self.moment(daten),
            "roadmap.pflegen" | "chronik.einrichten" => self.einfach(daten),
            "anweisung.merken" => self.merken(daten),
            "anweisung.loeschen" => self.loeschen(daten),
            "freigabe.entscheiden" => self.freigeben(daten),
            "ki.aktion" => self.aktion(daten),
            "ki.neu" => self.neu(),
            "ki.fragen" => self.fragen(daten),
            "regeln.helfen" => self.helfen(daten),
            "tresor.hineinlegen" => self.hineinlegen(daten),
            "projekt.anlegen" => self.anlegen(daten),
            "projekt.entfernen" => self.entfernen(daten),
            "projekt.pruefen" => self.vorpruefen(daten),
            "projekt.aendern" => self.aendern(daten),
            "kasse.budget" => self.budget(daten),
            anders => Err(format!("Befehl ohne Ausführung: {anders}")),
        }
    }

    fn geben(&self, daten: &JsonWert) -> Ergebnis {
        let (text, kennung) = (Self::gestrichen(daten, "text"), Self::wort(daten, "projekt"));
        if !self.bekannt(&kennung) {
            return Self::ungueltig(Self::KEIN_PROJEKT);
        }
        if !Self::AUFTRAG.contains(&text.chars().count()) {
            return Self::ungueltig("Beschreibe den Auftrag in 10 bis 2000 Zeichen.");
        }
        let auftrag = self.auftrag(&kennung);
        let status = Self::status(&auftrag);
        if status.as_deref().is_some_and(|status| Lauf::<Claude, Prozesse, Https>::AKTIV.contains(&status)) {
            return Self::belegt("Es läuft schon ein Auftrag. Der nächste geht, wenn er fertig ist.");
        }
        let seit = auftrag.feld("zeit").filter(|zeit| KiKasse::wahr(zeit)).and_then(Projektliste::zahl).unwrap_or(0.0);
        if status.as_deref() == Some("prüft") && (self.jetzt)() - seit < Lage::<Prozesse, Https>::HAENGT {
            return Self::belegt("Die Einschätzung läuft noch. Gleich ist sie fertig.");
        }
        let felder = vec![("art", Self::text("bauen")), ("projekt", Self::text(&kennung)), ("text", Self::text(&text))];
        self.wunsch(felder, &format!("du hast beauftragt: {}", Self::anfang(&text, Self::VORSCHAU)), &kennung)
    }

    fn regeln(&self, daten: &JsonWert) -> Ergebnis {
        let (kennung, art) = (Self::wort(daten, "projekt"), Self::wort(daten, "art"));
        if !self.bekannt(&kennung) || !Self::REGELARTEN.iter().any(|(bekannt, _)| *bekannt == art) {
            return Self::ungueltig(Self::KEINE_ANFRAGE);
        }
        let text = Self::gestrichen(daten, "text");
        let (art, hinweis) = if art == "regeln-ordnen" {
            let kaesten = RegelHelfer::KAESTEN.iter().map(|(titel, _, hilfe)| format!("{titel} ({hilfe})")).collect::<Vec<_>>().join("; ");
            ("regeln".to_owned(), Auswertung::gestrichen(&format!("{}{kaesten}{}", Self::ORDNEN_ANFANG, Self::ORDNEN_ENDE)))
        } else {
            (art, Self::gestrichen(daten, "hinweis"))
        };
        if text.chars().count() > KiHilfe::<Claude, Prozesse>::GROESSE || (art == "regeln-speichern" && text.chars().count() < Self::REGELN_MINDEST) {
            return Self::ungueltig("Die CLAUDE.md ist leer oder zu lang.");
        }
        let beschreibung = Self::REGELARTEN.iter().find(|(bekannt, _)| *bekannt == art).map_or("", |(_, beschreibung)| *beschreibung);
        let felder = vec![("art", Self::text(&art)), ("projekt", Self::text(&kennung)), ("text", Self::text(&text)), ("hinweis", Self::text(&Self::anfang(&hinweis, Self::HINWEIS)))];
        self.wunsch(felder, beschreibung, &kennung)
    }

    fn entscheiden(&self, daten: &JsonWert) -> Ergebnis {
        let (kennung, art) = (Self::wort(daten, "projekt"), Self::wort(daten, "art"));
        if !self.bekannt(&kennung) || !["auftrag-bauen", "auftrag-verwerfen"].contains(&art.as_str()) {
            return Self::ungueltig(Self::KEINE_ANFRAGE);
        }
        if Self::status(&self.auftrag(&kennung)).as_deref() != Some("eingeschätzt") {
            return Self::belegt("Es wartet kein eingeschätzter Auftrag.");
        }
        let regeln = daten.feld("regeln").is_some_and(KiKasse::wahr);
        let text = if art == "auftrag-bauen" {
            format!("du gibst den Auftrag zum Bauen frei{}", if regeln { " und passt die Regel an" } else { "" })
        } else {
            "du verwirfst den Auftrag nach der Einschätzung".to_owned()
        };
        self.wunsch(vec![("art", Self::text(&art)), ("projekt", Self::text(&kennung)), ("regeln", JsonWert::Wahrheit(regeln))], &text, &kennung)
    }

    fn einfach(&self, daten: &JsonWert) -> Ergebnis {
        let (kennung, art) = (Self::wort(daten, "projekt"), Self::wort(daten, "art"));
        let Some((_, text)) = Self::EINFACHE.iter().find(|(bekannt, _)| *bekannt == art) else { return Self::ungueltig(Self::KEINE_ANFRAGE) };
        if !self.bekannt(&kennung) {
            return Self::ungueltig(Self::KEINE_ANFRAGE);
        }
        self.wunsch(vec![("art", Self::text(&art)), ("projekt", Self::text(&kennung))], text, &kennung)
    }

    fn moment(&self, daten: &JsonWert) -> Ergebnis {
        let kennung = Self::wort(daten, "projekt");
        if !self.bekannt(&kennung) {
            return Self::ungueltig(Self::KEIN_PROJEKT);
        }
        self.wunsch(vec![("art", Self::text("moment")), ("projekt", Self::text(&kennung))], "du lässt das ganze Projekt neu lesen", &kennung)
    }

    fn abbrechen(&self, daten: &JsonWert) -> Ergebnis {
        let kennung = Self::wort(daten, "projekt");
        if !self.bekannt(&kennung) {
            return Self::ungueltig(Self::KEIN_PROJEKT);
        }
        self.wunsch(vec![("art", Self::text("abbrechen")), ("projekt", Self::text(&kennung))], "du hast den Auftrag abgebrochen", &kennung)
    }

    fn aktion(&self, daten: &JsonWert) -> Ergebnis {
        let (art, kennung) = (Self::wort(daten, "art"), Self::wort(daten, "projekt"));
        let Some((_, beschreibung)) = Gespraech::AKTIONEN.iter().find(|(bekannt, _)| *bekannt == art) else { return Self::ungueltig("Diese Aktion gibt es nicht.") };
        if !self.bekannt(&kennung) {
            return Self::ungueltig("Diese Aktion gibt es nicht.");
        }
        self.wunsch(vec![("art", Self::text(&art)), ("projekt", Self::text(&kennung))], &format!("du hast angestoßen: {beschreibung}"), &kennung)
    }

    fn merken(&self, daten: &JsonWert) -> Ergebnis {
        let anweisungen = Anweisungen::oeffnen(&self.ort(Ort::ANWEISUNGEN));
        let text = Self::wort(daten, "text");
        if let Some(fehlt) = anweisungen.pruefen(&text).first() {
            return Self::ungueltig(&format!("{fehlt}."));
        }
        let eintrag = anweisungen.hinzufuegen(&text, (self.jetzt)())?;
        self.notieren("anweisung", &format!("neu: {}", Projektliste::wort(eintrag.feld("text"))), "")?;
        Self::antwort(&eintrag)
    }

    fn loeschen(&self, daten: &JsonWert) -> Ergebnis {
        let anweisungen = Anweisungen::oeffnen(&self.ort(Ort::ANWEISUNGEN));
        let entfernt = anweisungen.entfernen(&Self::wort(daten, "id")).map_err(|fehler| format!("Anweisungen nicht geschrieben: {fehler}"))?;
        let Some(eintrag) = entfernt else { return Self::problem(StatusCode::NOT_FOUND, "not_found", "Diese Anweisung gibt es nicht mehr.") };
        self.notieren("anweisung", &format!("gelöscht: {}", Projektliste::wort(eintrag.feld("text"))), "")?;
        Self::antwort(&Auswertung::tafel(vec![("id", eintrag.feld("id").cloned().unwrap_or(JsonWert::Nichts))]))
    }

    fn freigeben(&self, daten: &JsonWert) -> Ergebnis {
        let (art, projekt) = (Self::wort(daten, "art"), Self::wort(daten, "projekt"));
        let grund = Self::anfang(&Self::gestrichen(daten, "grund"), Self::HINWEIS);
        let brief = Auswertung::tafel(vec![("art", Self::text(&art)), ("projekt", Self::text(&projekt)), ("sha", Self::text(&Self::wort(daten, "sha"))), ("grund", Self::text(&grund))]);
        let stand = Stand::oeffnen(&self.ort(Ort::STAND));
        if let Some(fehlt) = Entscheidung::aus(&brief, &stand.projekt(&projekt)).broken().first() {
            return Self::problem(StatusCode::CONFLICT, "conflict", &format!("{fehlt}."));
        }
        self.einwerfen_brief(Ort::ENTSCHEIDUNGEN, &brief)?;
        let text = if grund.is_empty() { art } else { format!("{art}: {grund}") };
        self.notieren("entscheidung", &text, &projekt)?;
        Self::erledigt()
    }

    fn einwerfen_brief(&self, ordner: &str, brief: &JsonWert) -> Result<(), String> {
        Briefkasten::neu(self.ort(ordner)).einwerfen(brief).map(drop).map_err(|fehler| format!("Brief nicht eingeworfen ({ordner}): {fehler}"))
    }

    fn neu(&self) -> Ergebnis {
        Gespraech::neu(self.tagebuch.clone(), self.jetzt).neu_beginnen()?;
        Self::erledigt()
    }

    fn nicht_angeschlossen() -> Ergebnis {
        Self::problem(StatusCode::NOT_IMPLEMENTED, "not_implemented", Seite::NICHT_ANGESCHLOSSEN)
    }

    fn nicht_gefunden() -> Ergebnis {
        Self::problem(StatusCode::NOT_FOUND, "not_found", Self::KEIN_PROJEKT)
    }

    fn liste(&self) -> Projektliste {
        Projektliste::oeffnen(&self.ort(Ort::PROJEKTLISTE))
    }

    fn projekt(&self, kennung: &str) -> Projekt {
        Projekt::aus(&self.liste(), kennung, &self.ort(Ort::PROJEKTE), &self.ort(Ort::REGELN), Path::new(Ort::PROGRAMM).join("werft"))
    }

    fn kassen(&self, konto: &str) -> Kassenlage {
        Kassenlage::unter(&self.wurzel, konto, (self.jetzt)() as i64)
    }

    fn verbergen(wert: &str) {
        if !wert.is_empty() {
            Log::verbergen(wert);
        }
    }

    fn urteil(ok: Option<bool>, text: &str) -> Ergebnis {
        Self::antwort(&Auswertung::tafel(vec![("ok", ok.map_or(JsonWert::Nichts, JsonWert::Wahrheit)), ("text", Self::text(text))]))
    }

    fn betrag_text(betrag: f64) -> String {
        format!("{betrag:.0}")
    }

    fn gespraechslage(lage: &mut JsonWert) -> Vec<(String, String)> {
        if let Some(JsonWert::Liste(projekte)) = lage.feld_mut("projekte") {
            for projekt in projekte {
                if let JsonWert::Tafel(paare) = projekt {
                    paare.retain(|(name, _)| !Self::CHAT_OHNE.contains(&name.as_str()));
                }
            }
        }
        let Some(JsonWert::Tafel(ki)) = lage.feld_mut("ki") else { return Vec::new() };
        let Some(stelle) = ki.iter().position(|(name, _)| name == "arbeitet_gerade") else { return Vec::new() };
        match ki.remove(stelle).1 {
            JsonWert::Liste(eintraege) => eintraege.iter().map(|eintrag| (Projektliste::wort(eintrag.feld("was")), Projektliste::wort(eintrag.feld("seit")))).collect(),
            _ => Vec::new(),
        }
    }

    fn verlauf(daten: &JsonWert) -> String {
        let Some(JsonWert::Liste(eintraege)) = daten.feld("verlauf") else { return String::new() };
        eintraege[eintraege.len().saturating_sub(Self::VERLAUF)..]
            .iter()
            .filter(|eintrag| matches!(eintrag, JsonWert::Tafel(_)))
            .map(|eintrag| {
                let wer = if matches!(eintrag.feld("wer"), Some(JsonWert::Text(wer)) if wer == "du") { "Mensch" } else { "Helfer" };
                format!("{wer}: {}", Self::anfang(&Projektliste::wort(eintrag.feld("text")), Self::VERLAUFSTEXT))
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    fn fragen(&self, daten: &JsonWert) -> Ergebnis {
        let Some(dienste) = &self.dienste else { return Self::nicht_angeschlossen() };
        let frage = Self::wort(daten, "text");
        let gespraech = Gespraech::neu(self.tagebuch.clone(), self.jetzt);
        if let Some(fehlt) = gespraech.pruefen(&frage).first() {
            return Self::ungueltig(&format!("{fehlt}."));
        }
        let mut lage = (dienste.lage)()?;
        let arbeit = Self::gespraechslage(&mut lage);
        let mut kassen = self.kassen(Projektliste::CHAT);
        match (dienste.chat)(&gespraech, &frage, &JsonSchreiber::ZEILE.text(&lage), &arbeit, &mut kassen) {
            Ok(antwort) => Self::antwort(&antwort),
            Err(grund) => Self::problem(StatusCode::SERVICE_UNAVAILABLE, "ki", &grund),
        }
    }

    fn helfen(&self, daten: &JsonWert) -> Ergebnis {
        let Some(dienste) = &self.dienste else { return Self::nicht_angeschlossen() };
        let (kennung, frage) = (Self::wort(daten, "projekt"), Self::wort(daten, "text"));
        if !self.bekannt(&kennung) {
            return Self::nicht_gefunden();
        }
        if let Some(fehlt) = RegelHelfer.pruefen(&frage).first() {
            return Self::ungueltig(&format!("{fehlt}."));
        }
        let mut kassen = self.kassen(&kennung);
        match (dienste.helfen)(&self.projekt(&kennung), &frage, &Self::verlauf(daten), &mut kassen) {
            Ok(antwort) => Self::antwort(&antwort),
            Err(grund) => Self::problem(StatusCode::SERVICE_UNAVAILABLE, "ki", &grund),
        }
    }

    fn artname(art: &str) -> &'static str {
        Schluesselbrief::ARTEN.iter().find(|(bekannt, _)| *bekannt == art).map_or("", |(_, name)| *name)
    }

    fn hineinlegen(&self, daten: &JsonWert) -> Ergebnis {
        let (projekt, art, wert) = (Self::wort(daten, "projekt"), Self::wort(daten, "art"), Self::gestrichen(daten, "wert"));
        Self::verbergen(&wert);
        let paare = vec![("projekt".to_owned(), Self::text(&projekt)), ("art".to_owned(), Self::text(&art)), ("wert".to_owned(), Self::text(&wert))];
        if let Some(fehlt) = Schluesselbrief::aus(&paare, &self.liste()).broken().first() {
            return Self::ungueltig(&format!("{fehlt}."));
        }
        self.einwerfen_brief(Ort::SCHLUESSELBRIEFE, &JsonWert::Tafel(paare))?;
        let titel = if projekt.is_empty() { "allgemein".to_owned() } else { self.projekt(&projekt).titel() };
        self.notieren("tresor", &format!("{} hineingelegt ({titel})", Self::artname(&art)), &projekt)?;
        Self::erledigt()
    }

    fn schluesselbund(daten: &JsonWert) -> Result<Vec<(&'static str, String)>, String> {
        let roh = daten.feld("schluessel").filter(|wert| matches!(wert, JsonWert::Tafel(_)));
        let mut bund = Vec::new();
        for art in Schluesselbrief::PROJEKTARTEN {
            let wert = roh.map(|roh| Self::gestrichen(roh, art)).unwrap_or_default();
            Self::verbergen(&wert);
            if !wert.is_empty() && !Schluesselbrief::form(&wert) {
                return Err(format!("Der {} sieht nicht richtig aus.", Self::artname(art)));
            }
            bund.push((*art, wert));
        }
        Ok(bund)
    }

    fn einlegen(&self, kennung: &str, titel: &str, bund: &[(&'static str, String)]) -> Result<(), String> {
        for (art, wert) in bund.iter().filter(|(_, wert)| !wert.is_empty()) {
            self.einwerfen_brief(Ort::SCHLUESSELBRIEFE, &Auswertung::tafel(vec![("projekt", Self::text(kennung)), ("art", Self::text(art)), ("wert", Self::text(wert))]))?;
            self.notieren("tresor", &format!("{} hineingelegt ({titel})", Self::artname(art)), kennung)?;
        }
        Ok(())
    }

    fn unzulaessig(liste: &Projektliste, neu: &JsonWert) -> Option<String> {
        if let Some(fehlt) = liste.pruefen(neu).first() {
            return Some((*fehlt).to_owned());
        }
        neu.feld("budget").and_then(Projektliste::betrag).and_then(|betrag| liste.passt(None, betrag))
    }

    fn gespeichert(fehler: io::Error) -> String {
        format!("Projektliste nicht gespeichert: {fehler}")
    }

    fn konto(&self) -> String {
        let stand = JsonWert::Tafel(JsonLeser::datei_tafel::<Self>(&self.ort(Ort::TRESORSTAND)).unwrap_or_default());
        Projektliste::wort(stand.feld(&Tresor::<Https, Chown>::platz("", "github-token")).and_then(|eintrag| eintrag.feld("konto")))
    }

    fn gruenden(&self, daten: &JsonWert) -> Ergebnis {
        let konto = self.konto();
        if konto.is_empty() {
            return Self::ungueltig("Erst den GitHub-Token für alle Projekte in den Tresor legen.");
        }
        let (titel, weg) = (Self::gestrichen(daten, "titel"), Self::wort(daten, "weg"));
        let idee = Self::anfang(&Self::gestrichen(daten, "idee"), Self::HINWEIS);
        let github = format!("{konto}/{}", Projektliste::slug(&titel));
        let gruendung = Auswertung::tafel(vec![("weg", Self::text(&weg)), ("idee", Self::text(&idee)), ("zeit", JsonWert::Komma((self.jetzt)()))]);
        let neu =
            Auswertung::tafel(vec![("titel", Self::text(&titel)), ("github", Self::text(&github)), ("budget", daten.feld("budget").cloned().unwrap_or(JsonWert::Nichts)), ("gruendung", gruendung)]);
        let kennung = {
            let _sperre = Projektliste::sperren();
            let mut liste = self.liste();
            if let Some(fehlt) = Self::unzulaessig(&liste, &neu) {
                return Self::ungueltig(&format!("{fehlt}."));
            }
            liste.anlegen(&neu)?
        };
        self.einwerfen(Ort::ENTSCHEIDUNGEN, vec![("art", Self::text("gruenden")), ("projekt", Self::text(&kennung))])?;
        let wege = Projektliste::WEGE.iter().find(|(bekannt, _)| *bekannt == weg).map_or("", |(_, name)| *name);
        let betrag = neu.feld("budget").and_then(Projektliste::betrag).unwrap_or_default();
        self.notieren("projekt", &format!("wird gegründet: {titel} ({wege}) als {github}, Budget {} $ im Monat", Self::betrag_text(betrag)), &kennung)?;
        Self::antwort(&Auswertung::tafel(vec![("kennung", Self::text(&kennung))]))
    }

    fn anlegen(&self, daten: &JsonWert) -> Ergebnis {
        if daten.feld("neu").is_some_and(KiKasse::wahr) {
            return self.gruenden(daten);
        }
        let (titel, github) = (Self::gestrichen(daten, "titel"), Self::gestrichen(daten, "github"));
        let neu = Auswertung::tafel(vec![("titel", Self::text(&titel)), ("github", Self::text(&github)), ("budget", daten.feld("budget").cloned().unwrap_or(JsonWert::Nichts))]);
        let bund = match Self::schluesselbund(daten) {
            Ok(bund) => bund,
            Err(fehler) => return Self::ungueltig(&fehler),
        };
        let kennung = {
            let _sperre = Projektliste::sperren();
            let mut liste = self.liste();
            if let Some(fehlt) = Self::unzulaessig(&liste, &neu) {
                return Self::ungueltig(&format!("{fehlt}."));
            }
            liste.anlegen(&neu)?
        };
        self.einlegen(&kennung, &titel, &bund)?;
        let betrag = neu.feld("budget").and_then(Projektliste::betrag).unwrap_or_default();
        self.notieren("projekt", &format!("neu angelegt: {titel} ({github}), Budget {} $ im Monat", Self::betrag_text(betrag)), &kennung)?;
        for art in ["moment", "pruefen"] {
            self.einwerfen(Ort::WUENSCHE, vec![("art", Self::text(art)), ("projekt", Self::text(&kennung))])?;
        }
        Self::antwort(&Auswertung::tafel(vec![("kennung", Self::text(&kennung))]))
    }

    fn entfernen(&self, daten: &JsonWert) -> Ergebnis {
        let kennung = Self::wort(daten, "projekt");
        if !self.bekannt(&kennung) {
            return Self::nicht_gefunden();
        }
        let titel = self.projekt(&kennung).titel();
        if Self::wort(daten, "bestaetigung") != titel {
            return Self::ungueltig("Zur Bestätigung den Namen des Projekts genau eintippen.");
        }
        if JsonWert::Tafel(Zustand::oeffnen(&self.ort(Ort::ZUSTAND)).projekt(&kennung)).feld("auftrag").is_some_and(KiKasse::wahr) {
            return Self::belegt("Erst den laufenden Auftrag abbrechen.");
        }
        if Stand::oeffnen(&self.ort(Ort::STAND)).offen(&kennung) {
            return Self::belegt("Erst die offene Freigabe abschließen.");
        }
        {
            let _sperre = Projektliste::sperren();
            self.liste().streichen(&kennung).map_err(Self::gespeichert)?;
        }
        self.kassen(&kennung).kasse.streichen().map_err(|fehler| format!("Kasse nicht geschrieben: {fehler}"))?;
        for ordner in [Ort::WUENSCHE, Ort::ENTSCHEIDUNGEN, Ort::SCHLUESSELBRIEFE, Ort::VORSCHAUBRIEFE] {
            self.einwerfen(ordner, vec![("art", Self::text("entfernen")), ("projekt", Self::text(&kennung))])?;
        }
        self.notieren("projekt", &format!("{titel} wird vom Tower entfernt (GitHub und crates.io bleiben)"), &kennung)?;
        Self::erledigt()
    }

    fn aendern(&self, daten: &JsonWert) -> Ergebnis {
        let kennung = Self::wort(daten, "projekt");
        if !self.bekannt(&kennung) {
            return Self::nicht_gefunden();
        }
        let titel = Self::gestrichen(daten, "titel");
        let betrag = daten.feld("budget").and_then(Projektliste::betrag);
        if !Self::TITEL_LAENGE.contains(&titel.chars().count()) {
            return Self::ungueltig("Der Name ist 2 bis 40 Zeichen lang.");
        }
        let Some(betrag) = betrag else { return Self::ungueltig(Self::BUDGET_FALSCH) };
        let bund = match Self::schluesselbund(daten) {
            Ok(bund) => bund,
            Err(fehler) => return Self::ungueltig(&fehler),
        };
        {
            let _sperre = Projektliste::sperren();
            let mut liste = self.liste();
            if let Some(zuviel) = liste.passt(Some(&kennung), betrag) {
                return Self::ungueltig(&format!("{zuviel}."));
            }
            liste.aendern(&kennung, &titel, betrag).map_err(Self::gespeichert)?;
        }
        self.einlegen(&kennung, &titel, &bund)?;
        self.notieren("projekt", &format!("geändert: {titel}, Budget {} $ im Monat", Self::betrag_text(betrag)), &kennung)?;
        Self::erledigt()
    }

    fn budget(&self, daten: &JsonWert) -> Ergebnis {
        let konto = Self::wort(daten, "konto");
        if konto == "gesamt" {
            return self.gesamtbudget(daten);
        }
        let betrag = daten.feld("budget").and_then(Projektliste::betrag);
        let chat = konto == Projektliste::CHAT;
        if !chat && !self.bekannt(&konto) {
            return Self::nicht_gefunden();
        }
        let Some(betrag) = betrag else { return Self::ungueltig(Self::BUDGET_FALSCH) };
        let teilung = Self::wort(daten, "teilung");
        if !teilung.is_empty() && !Projektliste::TEILUNGEN.contains(&teilung.as_str()) {
            return Self::ungueltig("Teilung ist tag, woche oder monat.");
        }
        {
            let _sperre = Projektliste::sperren();
            let mut liste = self.liste();
            if let Some(zuviel) = liste.passt(Some(&konto), betrag).filter(|_| !chat) {
                return Self::ungueltig(&format!("{zuviel}."));
            }
            liste.budget_setzen(&konto, betrag, Some(teilung.as_str()).filter(|teilung| !teilung.is_empty())).map_err(Self::gespeichert)?;
        }
        let titel = if chat { "Chat".to_owned() } else { self.projekt(&konto).titel() };
        let geteilt = Self::TEILUNGSTEXTE.iter().find(|(bekannt, _)| *bekannt == teilung).map_or("", |(_, text)| *text);
        self.notieren("kasse", &format!("Budget {titel}: {} $ im Monat{geteilt}", Self::betrag_text(betrag)), if chat { "" } else { &konto })?;
        Self::erledigt()
    }

    fn gesamtbudget(&self, daten: &JsonWert) -> Ergebnis {
        let Some(betrag) = daten.feld("budget").and_then(Projektliste::zahl).map(Projektliste::runden) else { return Self::ungueltig("Das Gesamtbudget ist eine Zahl.") };
        let uhrzeit = Self::wort(daten, "uhrzeit");
        let tag = daten.feld("tag").filter(|tag| !matches!(tag, JsonWert::Nichts));
        let (gekuerzt, tag) = {
            let _sperre = Projektliste::sperren();
            let mut liste = self.liste();
            if !(1.0..=Projektliste::GESAMT_GRENZE).contains(&betrag) {
                return Self::ungueltig(&format!("Das Gesamtbudget liegt zwischen 1 und {} $.", Projektliste::GESAMT_GRENZE));
            }
            if betrag < liste.projekte().len() as f64 {
                return Self::ungueltig("Jedes Projekt braucht mindestens 1 $.");
            }
            let tag = match tag {
                None => None,
                Some(wert) => match Projektliste::abrechnung_tag(Some(wert), &uhrzeit) {
                    Some(tag) => Some(tag),
                    None => return Self::ungueltig("Der Reset ist an einem Tag 1 bis 28 um HH:MM."),
                },
            };
            let gekuerzt = liste.gesamt_setzen(betrag).map_err(Self::gespeichert)?;
            if let Some(tag) = tag {
                liste.abrechnung_setzen(tag, &uhrzeit).map_err(Self::gespeichert)?;
            }
            (gekuerzt, tag)
        };
        let reset = tag.map(|tag| format!(", Reset am {tag}. um {uhrzeit}")).unwrap_or_default();
        let kuerzung = if gekuerzt { ", alle Projekte anteilig gekürzt" } else { "" };
        self.notieren("kasse", &format!("Gesamtbudget: {} $ im Monat{reset}{kuerzung}", Self::betrag_text(betrag)), "")?;
        Self::antwort(&Auswertung::tafel(vec![("ok", JsonWert::Wahrheit(true)), ("gekuerzt", JsonWert::Wahrheit(gekuerzt))]))
    }

    fn vorpruefen(&self, daten: &JsonWert) -> Ergebnis {
        let Some(dienste) = &self.dienste else { return Self::nicht_angeschlossen() };
        let (art, repo, wert) = (Self::wort(daten, "art"), Self::gestrichen(daten, "github"), Self::gestrichen(daten, "wert"));
        Self::verbergen(&wert);
        if Self::artname(&art).is_empty() {
            return Self::ungueltig("Diese Schlüsselart gibt es nicht.");
        }
        if wert.is_empty() {
            return self.nachpruefen(dienste, &Self::wort(daten, "projekt"), &art);
        }
        if !Schluesselbrief::form(&wert) {
            return Self::urteil(Some(false), "sieht nicht richtig aus (20 bis 300 Zeichen, ohne Leerzeichen)");
        }
        if art == "crates-token" {
            return if wert.starts_with("cio") {
                Self::urteil(None, "Format stimmt, crates.io prüft ihn beim ersten Veröffentlichen")
            } else {
                Self::urteil(Some(false), "ein crates.io-Token beginnt mit cio")
            };
        }
        if art == "github-token" && repo.is_empty() {
            let (gut, text) = (dienste.pruefen)(&art, &wert, "");
            return Self::urteil(gut, &text);
        }
        if art == "github-token" && !Projektliste::repo_passt(&repo) {
            return Self::urteil(Some(false), "zuerst das Repo als BESITZER/NAME eintragen");
        }
        let (gut, mut text) = (dienste.pruefen)(&art, &wert, &repo);
        let mut pakete = None;
        if gut == Some(true) && art == "github-token" {
            pakete = Some(match (dienste.pakete)(&repo, &wert) {
                Ok(pakete) => pakete,
                Err(fehler) => {
                    Self::log("pakete", &[("wo", &repo), ("ergebnis", &fehler)]);
                    text.push_str(", aber keine Cargo.toml im Repo gefunden");
                    Vec::new()
                }
            });
        }
        let mut felder = vec![("ok", gut.map_or(JsonWert::Nichts, JsonWert::Wahrheit)), ("text", Self::text(&text))];
        if let Some(pakete) = pakete {
            felder.push(("pakete", JsonWert::Liste(pakete.iter().map(|(name, version)| Auswertung::tafel(vec![("name", Self::text(name)), ("version", Self::text(version))])).collect())));
        }
        Self::antwort(&Auswertung::tafel(felder))
    }

    fn eintrag(&self, platz: &str) -> JsonWert {
        let stand = JsonWert::Tafel(JsonLeser::datei_tafel::<Self>(&self.ort(Ort::TRESORSTAND)).unwrap_or_default());
        stand.feld(platz).cloned().unwrap_or(JsonWert::Tafel(Vec::new()))
    }

    fn nachpruefen(&self, dienste: &Dienste, projekt: &str, art: &str) -> Ergebnis {
        let paare = vec![("projekt".to_owned(), Self::text(projekt)), ("art".to_owned(), Self::text(art)), ("nachpruefen".to_owned(), JsonWert::Wahrheit(true))];
        let mut fall = Schluesselbrief::aus(&paare, &self.liste());
        fall.wert = Some(Schluesselbrief::PROBE.to_owned());
        if let Some(fehlt) = fall.broken().first() {
            return Self::ungueltig(&format!("{fehlt}."));
        }
        let platz = Tresor::<Https, Chown>::platz(projekt, art);
        let zeit = |eintrag: &JsonWert| eintrag.feld("zeit").and_then(Projektliste::zahl).unwrap_or(0.0);
        let vorher = zeit(&self.eintrag(&platz));
        self.einwerfen_brief(Ort::SCHLUESSELBRIEFE, &JsonWert::Tafel(paare))?;
        let ende = Instant::now() + dienste.frist;
        while Instant::now() < ende {
            let eintrag = self.eintrag(&platz);
            if zeit(&eintrag) > vorher {
                let text = format!("gespeicherter Schlüssel: {}", Projektliste::wort(eintrag.feld("pruefung")));
                return Self::antwort(&Auswertung::tafel(vec![("ok", eintrag.feld("ok").cloned().unwrap_or(JsonWert::Nichts)), ("text", Self::text(&text))]));
            }
            std::thread::sleep(Self::WARTEN.min(ende.saturating_duration_since(Instant::now())));
        }
        Self::urteil(Some(false), "Der Tresor hat nicht rechtzeitig geantwortet. Bitte gleich noch einmal testen.")
    }

    fn manifest<A: Anfrage>(github: &GitHub<A>, pfad: &str) -> Result<JsonWert, String> {
        let inhalt = github.aufrufen("GET", &format!("/contents/{}", Crates::<Https>::quote(pfad)), None, true).map_err(|fehler| fehler.to_string())?;
        let bytes = Secret::entbase64(&Projektliste::wort(inhalt.feld("content"))).ok_or("Inhalt ist kein Base64")?;
        TomlLeser::lesen(&String::from_utf8_lossy(&bytes))
    }

    fn mitglied(name: &str) -> bool {
        (1..=Self::MITGLIED).contains(&name.len()) && name.bytes().all(|zeichen| zeichen.is_ascii_alphanumeric() || matches!(zeichen, b'.' | b'_' | b'/' | b'-'))
    }

    pub(crate) fn paketname(manifest: &JsonWert) -> Option<String> {
        manifest.feld("package").and_then(|paket| paket.feld("name")).filter(|name| KiKasse::wahr(name)).map(|name| Projektliste::wort(Some(name)))
    }

    fn pakete<A: Anfrage>(github: &GitHub<A>, crates: &Crates<A>) -> Result<Vec<(String, String)>, String> {
        let wurzel = Self::manifest(github, "Cargo.toml")?;
        let mut namen: Vec<String> = Self::paketname(&wurzel).into_iter().collect();
        if let Some(JsonWert::Liste(mitglieder)) = wurzel.feld("workspace").and_then(|arbeitsraum| arbeitsraum.feld("members")) {
            for mitglied in mitglieder.iter().take(Self::PAKETE) {
                let JsonWert::Text(mitglied) = mitglied else { return Err("Ein Mitglied des Arbeitsraums ist kein Text".to_owned()) };
                if mitglied.contains(['*', '?', '[']) || !Self::mitglied(mitglied) {
                    continue;
                }
                let manifest = Self::manifest(github, &format!("{}/Cargo.toml", mitglied.trim_matches('/')))?;
                if let Some(name) = Self::paketname(&manifest).filter(|name| !namen.contains(name)) {
                    namen.push(name);
                }
            }
        }
        Ok(namen.into_iter().take(Self::PAKETE).map(|name| (crates.paket(&name).map(|paket| paket.version).unwrap_or_default(), name)).map(|(version, name)| (name, version)).collect())
    }
}

pub(crate) struct Sitzungen {
    offen: Mutex<Vec<(String, f64)>>,
}

impl Part for Sitzungen {
    type Level = Tier<5>;
    const NAME: &'static str = "Sitzungen";
    const RULES: &'static [Rule<Self>] = &[Rule { text: "Es gibt höchstens 64 offene Sitzungen", holds: |sitzungen| sitzungen.sperre().len() <= Sitzungen::GRENZE }];
}

impl Interface for Sitzungen {}

impl Sitzungen {
    pub(crate) const COOKIE: &'static str = "werft_sitzung";
    pub(crate) const DAUER: f64 = 43_200.0;
    const GRENZE: usize = 64;

    pub(crate) fn neu() -> Self {
        Self { offen: Mutex::new(Vec::new()) }
    }

    fn sperre(&self) -> MutexGuard<'_, Vec<(String, f64)>> {
        self.offen.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn ausstellen(&self, jetzt: f64) -> Option<String> {
        let token = Secret::token()?;
        let mut offen = self.sperre();
        offen.retain(|(_, bis)| *bis > jetzt);
        if offen.len() >= Self::GRENZE {
            offen.remove(0);
        }
        offen.push((Secret::digest(&token), jetzt + Self::DAUER));
        Some(token)
    }

    pub(crate) fn gueltig(&self, token: Option<&str>, jetzt: f64) -> bool {
        let Some(token) = token else { return false };
        let hash = Secret::digest(token);
        self.sperre().iter().any(|(vorhanden, bis)| *bis > jetzt && Secret::equal(vorhanden.as_bytes(), hash.as_bytes()))
    }

    pub(crate) fn beenden(&self, token: &str) -> bool {
        let hash = Secret::digest(token);
        let mut offen = self.sperre();
        let vorher = offen.len();
        offen.retain(|(vorhanden, _)| !Secret::equal(vorhanden.as_bytes(), hash.as_bytes()));
        offen.len() < vorher
    }
}

struct Offen {
    ticket: String,
    bis: f64,
    zustand: PasskeyRegistration,
    nutzer: Uuid,
    name: String,
    erster: bool,
}

parts!(Interface = 5: Offen);

pub(crate) struct Registrierung {
    webauthn: Webauthn,
    passkeys: Passkeys,
    sitzungen: Arc<Sitzungen>,
    offen: Mutex<Vec<Offen>>,
    jetzt: fn() -> f64,
}

impl Part for Registrierung {
    type Level = Tier<5>;
    const NAME: &'static str = "Registrierung";
    const RULES: &'static [Rule<Self>] = &[
        Rule { text: "Der Passkey-Speicher ist gültig", holds: |registrierung| registrierung.passkeys.broken().is_empty() },
        Rule { text: "Die Sitzungen sind gültig", holds: |registrierung| registrierung.sitzungen.broken().is_empty() },
        Rule { text: "Es laufen höchstens 16 Registrierungen", holds: |registrierung| registrierung.sperre().len() <= Registrierung::OFFEN },
    ];
}

impl Interface for Registrierung {}

impl Registrierung {
    pub(crate) const BEFEHLE: &'static [(&'static str, &'static str)] =
        &[("/api/anmeldung/registrieren/start", "anmeldung.registrieren_start"), ("/api/anmeldung/registrieren/ende", "anmeldung.registrieren_ende")];
    pub(crate) const FRIST: f64 = 300.0;
    const OFFEN: usize = 16;
    const NAME: std::ops::RangeInclusive<usize> = 1..=40;
    const STANDARDNAME: &'static str = "Passkey";
    const NUTZER: &'static str = "werft";
    const ANZEIGE: &'static str = "Werft";
    const CODE_MAX: usize = 64;
    const NICHT_ERLAUBT: &'static str = "Code oder Sitzung fehlt oder ist ungültig.";
    const NICHT_GEPRUEFT: &'static str = "Der Passkey wurde nicht akzeptiert.";
    const NICHT_GELESEN: &'static str = "Der Passkey konnte nicht gelesen werden.";

    pub(crate) fn bauen(einstellungen: &Einstellungen) -> Result<Webauthn, String> {
        let herkunft = einstellungen.oeffentlich().ok_or("Passkeys brauchen eine öffentliche Adresse in den Einstellungen.")?;
        let adresse = Url::parse(&herkunft).map_err(|fehler| format!("Öffentliche Adresse unlesbar: {fehler}"))?;
        let rp_id = einstellungen.rp_id().or_else(|| adresse.host_str().map(str::to_owned)).ok_or("Die Relying-Party-ID fehlt.")?;
        WebauthnBuilder::new(&rp_id, &adresse).and_then(|bauer| bauer.rp_name(Self::ANZEIGE).build()).map_err(|fehler| format!("Passkeys nicht möglich ({rp_id}, {herkunft}): {fehler}"))
    }

    pub(crate) fn aus(einstellungen: &Einstellungen, passkeys: Passkeys, sitzungen: Arc<Sitzungen>) -> Result<Self, String> {
        Ok(Self::mit(Self::bauen(einstellungen)?, passkeys, sitzungen, Uhr::jetzt))
    }

    pub(crate) fn mit(webauthn: Webauthn, passkeys: Passkeys, sitzungen: Arc<Sitzungen>, jetzt: fn() -> f64) -> Self {
        Self { webauthn, passkeys, sitzungen, offen: Mutex::new(Vec::new()), jetzt }
    }

    fn sperre(&self) -> MutexGuard<'_, Vec<Offen>> {
        self.offen.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn befehl(pfad: &str) -> Option<&'static str> {
        Self::BEFEHLE.iter().find(|(url, _)| *url == pfad).map(|(_, befehl)| *befehl)
    }

    pub(crate) fn ausfuehren(&self, befehl: &str, daten: &JsonWert, sitzung: Option<&str>) -> Ergebnis {
        match befehl {
            "anmeldung.registrieren_start" => self.starten(daten, sitzung),
            "anmeldung.registrieren_ende" => self.beenden(daten, sitzung),
            _ => Ok(Seite::fehlerteile(StatusCode::NOT_FOUND, "not_found", Seite::UNBEKANNT)),
        }
    }

    fn abgelehnt(befehl: &str, grund: &str) -> Ergebnis {
        Self::log("abgelehnt", &[("befehl", befehl), ("grund", grund)]);
        Ok(Seite::fehlerteile(StatusCode::UNAUTHORIZED, "unauthorized", Self::NICHT_ERLAUBT))
    }

    fn text<'a>(daten: &'a JsonWert, name: &str) -> &'a str {
        match daten.feld(name) {
            Some(JsonWert::Text(text)) => text.as_str(),
            _ => "",
        }
    }

    fn name(daten: &JsonWert) -> String {
        let name: String = Self::text(daten, "name").trim().chars().filter(|zeichen| !zeichen.is_control()).take(*Self::NAME.end()).collect();
        if name.is_empty() { Self::STANDARDNAME.to_owned() } else { name }
    }

    fn starten(&self, daten: &JsonWert, sitzung: Option<&str>) -> Ergebnis {
        const BEFEHL: &str = "anmeldung.registrieren_start";
        let jetzt = (self.jetzt)();
        let erster = self.passkeys.anzahl() == 0;
        if erster {
            let code = Self::text(daten, "code");
            let verbraucht = code.len() <= Self::CODE_MAX && self.passkeys.verbrauchen(code, jetzt).map_err(|fehler| format!("Code nicht prüfbar: {fehler}"))?;
            if !verbraucht {
                return Self::abgelehnt(BEFEHL, "Code falsch, abgelaufen oder schon verbraucht");
            }
        } else if !self.sitzungen.gueltig(sitzung, jetzt) {
            return Self::abgelehnt(BEFEHL, "keine gültige Sitzung");
        }
        let nutzer = self.passkeys.nutzer().unwrap_or_else(Uuid::new_v4);
        let bekannt: Vec<_> = self.passkeys.alle().iter().map(|passkey| passkey.cred_id().clone()).collect();
        let (optionen, zustand) = self
            .webauthn
            .start_passkey_registration(nutzer, Self::NUTZER, Self::ANZEIGE, Some(bekannt).filter(|liste| !liste.is_empty()))
            .map_err(|fehler| format!("Registrierung nicht startbar: {fehler}"))?;
        let optionen = serde_json::to_string(&optionen).map_err(|fehler| format!("Optionen nicht schreibbar: {fehler}"))?;
        let ticket = Secret::token().ok_or("Kein Zufall verfügbar")?;
        let name = Self::name(daten);
        {
            let mut offen = self.sperre();
            offen.retain(|vorhanden| vorhanden.bis > jetzt);
            if offen.len() >= Self::OFFEN {
                offen.remove(0);
            }
            offen.push(Offen { ticket: ticket.clone(), bis: jetzt + Self::FRIST, zustand, nutzer, name: name.clone(), erster });
        }
        Self::log("gestartet", &[("name", &name), ("erster", if erster { "ja" } else { "nein" })]);
        let koerper = format!("{{\"ticket\": \"{ticket}\", \"optionen\": {optionen}}}");
        Ok((StatusCode::OK, Seite::JSON, koerper.into_bytes(), Seite::API_CACHE))
    }

    fn beenden(&self, daten: &JsonWert, sitzung: Option<&str>) -> Ergebnis {
        const BEFEHL: &str = "anmeldung.registrieren_ende";
        let jetzt = (self.jetzt)();
        let ticket = Self::text(daten, "ticket");
        let gefunden = {
            let mut offen = self.sperre();
            offen.retain(|vorhanden| vorhanden.bis > jetzt);
            offen.iter().position(|vorhanden| Secret::equal(vorhanden.ticket.as_bytes(), ticket.as_bytes())).map(|stelle| offen.remove(stelle))
        };
        let Some(offen) = gefunden else { return Self::abgelehnt(BEFEHL, "Ticket unbekannt oder abgelaufen") };
        if !offen.erster && !self.sitzungen.gueltig(sitzung, jetzt) {
            return Self::abgelehnt(BEFEHL, "keine gültige Sitzung");
        }
        let ungueltig = |grund: &str, text: &str| {
            Self::log("abgelehnt", &[("befehl", BEFEHL), ("grund", grund)]);
            Ok(Seite::fehlerteile(StatusCode::BAD_REQUEST, "invalid", text))
        };
        let Some(anmeldedaten) = daten.feld("credential") else { return ungueltig("credential fehlt", Self::NICHT_GELESEN) };
        let anmeldedaten: RegisterPublicKeyCredential = match serde_json::from_str(&JsonSchreiber::ZEILE.text(anmeldedaten)) {
            Ok(anmeldedaten) => anmeldedaten,
            Err(fehler) => return ungueltig(&format!("credential unlesbar: {fehler}"), Self::NICHT_GELESEN),
        };
        let passkey = match self.webauthn.finish_passkey_registration(&anmeldedaten, &offen.zustand) {
            Ok(passkey) => passkey,
            Err(fehler) => return ungueltig(&format!("Prüfung gescheitert: {fehler}"), Self::NICHT_GEPRUEFT),
        };
        let anzahl = self.passkeys.hinzufuegen(offen.nutzer, &offen.name, &passkey, jetzt).map_err(|fehler| format!("Passkey nicht speicherbar: {fehler}"))?;
        Self::log("registriert", &[("name", &offen.name), ("anzahl", &anzahl.to_string())]);
        Ok((StatusCode::OK, Seite::JSON, format!("{{\"ok\": true, \"anzahl\": {anzahl}}}").into_bytes(), Seite::API_CACHE))
    }
}

struct Laufend {
    ticket: String,
    bis: f64,
    zustand: PasskeyAuthentication,
    adresse: String,
}

parts!(Interface = 5: Laufend);

pub(crate) type Zustellung = (Teile, Option<String>);

pub(crate) struct Einlass {
    webauthn: Option<Webauthn>,
    passkeys: Passkeys,
    sitzungen: Arc<Sitzungen>,
    laufend: Mutex<Vec<Laufend>>,
    sperre: Throttle,
    jetzt: fn() -> f64,
}

impl Part for Einlass {
    type Level = Tier<5>;
    const NAME: &'static str = "Einlass";
    const RULES: &'static [Rule<Self>] = &[
        Rule { text: "Der Passkey-Speicher ist gültig", holds: |einlass| einlass.passkeys.broken().is_empty() },
        Rule { text: "Die Sitzungen sind gültig", holds: |einlass| einlass.sitzungen.broken().is_empty() },
        Rule { text: "Es laufen höchstens 16 Anmeldungen", holds: |einlass| einlass.angemeldet().len() <= Einlass::OFFEN },
        Rule { text: "Die Sperre erlaubt mindestens einen Versuch", holds: |einlass| einlass.sperre.limit >= 1 },
    ];
}

impl Interface for Einlass {}

impl Einlass {
    pub(crate) const BEFEHLE: &'static [(&'static str, &'static str)] =
        &[("/api/anmeldung/start", "anmeldung.start"), ("/api/anmeldung/ende", "anmeldung.ende"), ("/api/anmeldung/abmelden", "anmeldung.abmelden")];
    pub(crate) const FRIST: f64 = 300.0;
    pub(crate) const VERSUCHE: u32 = 8;
    pub(crate) const FENSTER: u64 = 900;
    const OFFEN: usize = 16;
    const ATTRIBUTE: &'static str = "; Path=/; HttpOnly; Secure; SameSite=Strict";
    const API: &'static str = "/api/";
    const NICHT_ANGEMELDET: &'static str = "Bitte anmelden.";
    const ABGELEHNT: &'static str = "Die Anmeldung wurde nicht akzeptiert.";
    const NICHT_GELESEN: &'static str = "Der Passkey konnte nicht gelesen werden.";
    const KEIN_PASSKEY: &'static str = "Es ist noch kein Passkey eingerichtet.";
    const NICHT_EINGERICHTET: &'static str = "Die Anmeldung ist nicht eingerichtet.";

    pub(crate) fn aus(einstellungen: &Einstellungen, passkeys: Passkeys, sitzungen: Arc<Sitzungen>) -> Self {
        let webauthn = Registrierung::bauen(einstellungen).inspect_err(|grund| Self::log("passkeys_aus", &[("grund", grund)])).ok();
        Self::mit(webauthn, passkeys, sitzungen, Throttle::new(Self::VERSUCHE, Self::FENSTER), Uhr::jetzt)
    }

    pub(crate) fn mit(webauthn: Option<Webauthn>, passkeys: Passkeys, sitzungen: Arc<Sitzungen>, sperre: Throttle, jetzt: fn() -> f64) -> Self {
        Self { webauthn, passkeys, sitzungen, laufend: Mutex::new(Vec::new()), sperre, jetzt }
    }

    fn angemeldet(&self) -> MutexGuard<'_, Vec<Laufend>> {
        self.laufend.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn befehl(pfad: &str) -> Option<&'static str> {
        Self::BEFEHLE.iter().find(|(url, _)| *url == pfad).map(|(_, befehl)| *befehl)
    }

    fn offen(methode: &Method, pfad: &str) -> bool {
        match *methode {
            Method::POST => Self::befehl(pfad).is_some() || Registrierung::befehl(pfad).is_some(),
            Method::GET | Method::HEAD => !Seite::bereinigt(pfad).starts_with(Self::API),
            _ => false,
        }
    }

    pub(crate) async fn verlangen(State(einlass): State<Arc<Einlass>>, request: Request, next: Next) -> Response {
        let (methode, pfad) = (request.method().clone(), request.uri().path().to_owned());
        if Self::offen(&methode, &pfad) {
            return next.run(request).await;
        }
        let token = Cookies::get(request.headers(), Sitzungen::COOKIE);
        if einlass.sitzungen.gueltig(token.as_deref(), (einlass.jetzt)()) {
            return next.run(request).await;
        }
        let adresse = Seitenanfrage::adresse(&request);
        Self::log("ohne_sitzung", &[("methode", methode.as_str()), ("wo", &pfad), ("adresse", &adresse), ("cookie", if token.is_some() { "ungültig oder abgelaufen" } else { "fehlt" })]);
        Seitenanfrage::senden(&methode, Seite::fehlerteile(StatusCode::UNAUTHORIZED, "unauthorized", Self::NICHT_ANGEMELDET))
    }

    pub(crate) fn ausfuehren(&self, befehl: &str, daten: &JsonWert, adresse: &str, sitzung: Option<&str>) -> Result<Zustellung, String> {
        match befehl {
            "anmeldung.start" => self.starten(adresse),
            "anmeldung.ende" => self.beenden(daten, adresse),
            "anmeldung.abmelden" => Ok(self.abmelden(adresse, sitzung)),
            _ => Self::ohne(Seite::fehlerteile(StatusCode::NOT_FOUND, "not_found", Seite::UNBEKANNT)),
        }
    }

    fn cookie(token: &str, alter: f64) -> String {
        format!("{}={token}{}; Max-Age={alter:.0}", Sitzungen::COOKIE, Self::ATTRIBUTE)
    }

    fn ohne(teile: Teile) -> Result<Zustellung, String> {
        Ok((teile, None))
    }

    fn abgelehnt(befehl: &str, grund: &str, adresse: &str) -> Result<Zustellung, String> {
        Self::log("abgelehnt", &[("befehl", befehl), ("grund", grund), ("adresse", adresse)]);
        Self::ohne(Seite::fehlerteile(StatusCode::UNAUTHORIZED, "unauthorized", Self::ABGELEHNT))
    }

    fn gesperrt(befehl: &str, adresse: &str, wartezeit: u64) -> Result<Zustellung, String> {
        Self::log("gesperrt", &[("befehl", befehl), ("adresse", adresse), ("wartezeit_sekunden", &wartezeit.to_string())]);
        Self::ohne(Seite::fehlerteile(StatusCode::TOO_MANY_REQUESTS, "too_many", &format!("Zu viele Versuche. Bitte in {wartezeit} Sekunden erneut versuchen.")))
    }

    fn starten(&self, adresse: &str) -> Result<Zustellung, String> {
        const BEFEHL: &str = "anmeldung.start";
        let Some(webauthn) = &self.webauthn else {
            Self::log("abgelehnt", &[("befehl", BEFEHL), ("grund", "Passkeys sind nicht eingerichtet"), ("adresse", adresse)]);
            return Self::ohne(Seite::fehlerteile(StatusCode::SERVICE_UNAVAILABLE, "unavailable", Self::NICHT_EINGERICHTET));
        };
        let wartezeit = self.sperre.take(adresse);
        if wartezeit > 0 {
            return Self::gesperrt(BEFEHL, adresse, wartezeit);
        }
        let passkeys = self.passkeys.alle();
        if passkeys.is_empty() {
            self.sperre.give(adresse);
            Self::log("abgelehnt", &[("befehl", BEFEHL), ("grund", "kein Passkey gespeichert"), ("adresse", adresse)]);
            return Self::ohne(Seite::fehlerteile(StatusCode::CONFLICT, "conflict", Self::KEIN_PASSKEY));
        }
        let (optionen, zustand) = webauthn.start_passkey_authentication(&passkeys).map_err(|fehler| format!("Anmeldung nicht startbar: {fehler}"))?;
        let optionen = serde_json::to_string(&optionen).map_err(|fehler| format!("Optionen nicht schreibbar: {fehler}"))?;
        let ticket = Secret::token().ok_or("Kein Zufall verfügbar")?;
        let jetzt = (self.jetzt)();
        {
            let mut laufend = self.angemeldet();
            laufend.retain(|vorhanden| vorhanden.bis > jetzt);
            if laufend.len() >= Self::OFFEN {
                laufend.remove(0);
            }
            laufend.push(Laufend { ticket: ticket.clone(), bis: jetzt + Self::FRIST, zustand, adresse: adresse.to_owned() });
        }
        Self::log("gestartet", &[("adresse", adresse), ("passkeys", &passkeys.len().to_string())]);
        Self::ohne((StatusCode::OK, Seite::JSON, format!("{{\"ticket\": \"{ticket}\", \"optionen\": {optionen}}}").into_bytes(), Seite::API_CACHE))
    }

    fn beenden(&self, daten: &JsonWert, adresse: &str) -> Result<Zustellung, String> {
        const BEFEHL: &str = "anmeldung.ende";
        let jetzt = (self.jetzt)();
        let ticket = Registrierung::text(daten, "ticket");
        let gefunden = {
            let mut laufend = self.angemeldet();
            laufend.retain(|vorhanden| vorhanden.bis > jetzt);
            laufend.iter().position(|vorhanden| Secret::equal(vorhanden.ticket.as_bytes(), ticket.as_bytes()) && vorhanden.adresse == adresse).map(|stelle| laufend.remove(stelle))
        };
        let Some(laufend) = gefunden else {
            let wartezeit = self.sperre.take(adresse);
            return if wartezeit > 0 { Self::gesperrt(BEFEHL, adresse, wartezeit) } else { Self::abgelehnt(BEFEHL, "Ticket unbekannt, abgelaufen oder von einer anderen Adresse", adresse) };
        };
        let Some(webauthn) = &self.webauthn else { return Self::ohne(Seite::fehlerteile(StatusCode::SERVICE_UNAVAILABLE, "unavailable", Self::NICHT_EINGERICHTET)) };
        let ungueltig = |grund: &str| {
            Self::log("abgelehnt", &[("befehl", BEFEHL), ("grund", grund), ("adresse", adresse)]);
            Self::ohne(Seite::fehlerteile(StatusCode::BAD_REQUEST, "invalid", Self::NICHT_GELESEN))
        };
        let Some(anmeldedaten) = daten.feld("credential") else { return ungueltig("credential fehlt") };
        let anmeldedaten: PublicKeyCredential = match serde_json::from_str(&JsonSchreiber::ZEILE.text(anmeldedaten)) {
            Ok(anmeldedaten) => anmeldedaten,
            Err(fehler) => return ungueltig(&format!("credential unlesbar: {fehler}")),
        };
        let ergebnis = match webauthn.finish_passkey_authentication(&anmeldedaten, &laufend.zustand) {
            Ok(ergebnis) => ergebnis,
            Err(fehler) => return Self::abgelehnt(BEFEHL, &format!("Prüfung gescheitert: {fehler}"), adresse),
        };
        match self.passkeys.erneuern(&ergebnis) {
            Ok(geaendert) => Self::log("zaehler", &[("adresse", adresse), ("erneuert", if geaendert { "ja" } else { "nein" })]),
            Err(fehler) => Self::log("zaehler", &[("adresse", adresse), ("ergebnis", &format!("nicht gespeichert: {fehler}"))]),
        }
        let token = self.sitzungen.ausstellen(jetzt).ok_or("Kein Zufall verfügbar")?;
        self.sperre.give(adresse);
        Self::log("angemeldet", &[("adresse", adresse), ("sitzung_sekunden", &format!("{:.0}", Sitzungen::DAUER))]);
        Ok(((StatusCode::OK, Seite::JSON, b"{\"ok\": true}".to_vec(), Seite::API_CACHE), Some(Self::cookie(&token, Sitzungen::DAUER))))
    }

    fn abmelden(&self, adresse: &str, sitzung: Option<&str>) -> Zustellung {
        let beendet = sitzung.is_some_and(|token| self.sitzungen.beenden(token));
        Self::log("abgemeldet", &[("adresse", adresse), ("sitzung", if beendet { "beendet" } else { "keine gültige Sitzung" })]);
        ((StatusCode::OK, Seite::JSON, b"{\"ok\": true}".to_vec(), Seite::API_CACHE), Some(Self::cookie("", 0.0)))
    }
}

pub(crate) struct Push {
    schluessel: VapidSchluessel,
    abos: Abos,
    sitzungen: Arc<Sitzungen>,
    jetzt: fn() -> f64,
}

impl Part for Push {
    type Level = Tier<5>;
    const NAME: &'static str = "Push";
    const RULES: &'static [Rule<Self>] = &[
        Rule { text: "Der VAPID-Schlüssel-Speicher ist gültig", holds: |push| push.schluessel.broken().is_empty() },
        Rule { text: "Der Speicher der Abos ist gültig", holds: |push| push.abos.broken().is_empty() },
        Rule { text: "Die Sitzungen sind gültig", holds: |push| push.sitzungen.broken().is_empty() },
    ];
}

impl Interface for Push {}

impl Push {
    pub(crate) const BEFEHLE: &'static [(&'static str, &'static str)] =
        &[("/api/push/schluessel", "push.schluessel"), ("/api/push/abonnieren", "push.abonnieren"), ("/api/push/abmelden", "push.abmelden")];
    const NICHT_EINGERICHTET: &'static str = "Eilmeldungen sind nicht eingerichtet.";
    const UNGUELTIG: &'static str = "Das Abo konnte nicht gelesen werden.";
    const ZU_VIELE: &'static str = "Es sind schon zu viele Geräte angemeldet.";

    pub(crate) fn aus(ort: &Ort, sitzungen: Arc<Sitzungen>) -> Self {
        let unter = |fest: &str| ort.wurzel().join(fest.trim_start_matches('/'));
        Self::mit(VapidSchluessel::an(&unter(Ort::VAPID)), Abos::an(&unter(Ort::ABOS)), sitzungen, Uhr::jetzt)
    }

    pub(crate) fn mit(schluessel: VapidSchluessel, abos: Abos, sitzungen: Arc<Sitzungen>, jetzt: fn() -> f64) -> Self {
        Self { schluessel, abos, sitzungen, jetzt }
    }

    pub(crate) fn befehl(pfad: &str) -> Option<&'static str> {
        Self::BEFEHLE.iter().find(|(url, _)| *url == pfad).map(|(_, befehl)| *befehl)
    }

    fn antwort(felder: Vec<(&str, JsonWert)>) -> Ergebnis {
        Ok((StatusCode::OK, Seite::JSON, JsonSchreiber::ZEILE.text(&JsonWert::Tafel(felder.into_iter().map(|(name, wert)| (name.to_owned(), wert)).collect())).into_bytes(), Seite::API_CACHE))
    }

    pub(crate) fn ausfuehren(&self, befehl: &str, daten: &JsonWert, sitzung: Option<&str>) -> Ergebnis {
        if !self.sitzungen.gueltig(sitzung, (self.jetzt)()) {
            Self::log("abgelehnt", &[("befehl", befehl), ("grund", "keine gültige Sitzung")]);
            return Ok(Seite::fehlerteile(StatusCode::UNAUTHORIZED, "unauthorized", Einlass::NICHT_ANGEMELDET));
        }
        match befehl {
            "push.schluessel" => self.schluessel(),
            "push.abonnieren" => self.abonnieren(daten),
            "push.abmelden" => self.abmelden(daten),
            _ => Ok(Seite::fehlerteile(StatusCode::NOT_FOUND, "not_found", Seite::UNBEKANNT)),
        }
    }

    fn schluessel(&self) -> Ergebnis {
        let Some(oeffentlich) = self.schluessel.oeffentlich() else {
            Self::log("schluessel", &[("ergebnis", "kein VAPID-Schlüssel eingerichtet")]);
            return Ok(Seite::fehlerteile(StatusCode::SERVICE_UNAVAILABLE, "unavailable", Self::NICHT_EINGERICHTET));
        };
        Self::antwort(vec![("schluessel", JsonWert::Text(oeffentlich))])
    }

    fn abonnieren(&self, daten: &JsonWert) -> Ergebnis {
        const BEFEHL: &str = "push.abonnieren";
        if self.schluessel.oeffentlich().is_none() {
            Self::log("abgelehnt", &[("befehl", BEFEHL), ("grund", "kein VAPID-Schlüssel eingerichtet")]);
            return Ok(Seite::fehlerteile(StatusCode::SERVICE_UNAVAILABLE, "unavailable", Self::NICHT_EINGERICHTET));
        }
        let abo = match Abo::lesen(daten, (self.jetzt)()) {
            Ok(abo) => abo,
            Err(regeln) => {
                Self::log("abgelehnt", &[("befehl", BEFEHL), ("grund", &regeln.join("; "))]);
                return Ok(Seite::fehlerteile(StatusCode::UNPROCESSABLE_ENTITY, "invalid", Self::UNGUELTIG));
            }
        };
        if self.abos.anzahl() >= Abos::GRENZE && !self.abos.alle().iter().any(|vorhanden| vorhanden.geraet == abo.geraet) {
            Self::log("abgelehnt", &[("befehl", BEFEHL), ("grund", "Höchstzahl der Geräte erreicht")]);
            return Ok(Seite::fehlerteile(StatusCode::CONFLICT, "conflict", Self::ZU_VIELE));
        }
        let anzahl = self.abos.abonnieren(&abo).map_err(|fehler| format!("Abo nicht speicherbar: {fehler}"))?;
        Self::antwort(vec![("ok", JsonWert::Wahrheit(true)), ("geraet", JsonWert::Text(abo.geraet)), ("anzahl", JsonWert::Ganz(anzahl.to_string()))])
    }

    fn abmelden(&self, daten: &JsonWert) -> Ergebnis {
        let endpoint = Abo::text(daten, "endpoint");
        if endpoint.is_empty() || endpoint.len() > Abo::ENDPUNKT {
            Self::log("abgelehnt", &[("befehl", "push.abmelden"), ("grund", "Endpunkt fehlt oder ist zu lang")]);
            return Ok(Seite::fehlerteile(StatusCode::UNPROCESSABLE_ENTITY, "invalid", Self::UNGUELTIG));
        }
        let entfernt = self.abos.abmelden(&endpoint).map_err(|fehler| format!("Abo nicht entfernbar: {fehler}"))?;
        Self::antwort(vec![("ok", JsonWert::Wahrheit(true)), ("entfernt", JsonWert::Wahrheit(entfernt))])
    }
}

pub(crate) struct Seite {
    wurzel: PathBuf,
    zertifikate: PathBuf,
    lage: Option<Lieferant>,
    berichte: Option<Berichtquelle>,
    puls: Option<Arc<Puls>>,
    herkunft: Option<Herkunft>,
    annahme: Option<Arc<Annahme>>,
    registrierung: Option<Arc<Registrierung>>,
    einlass: Option<Arc<Einlass>>,
    push: Option<Arc<Push>>,
    client: Client,
}

pub(crate) type Lieferant = Arc<dyn Fn() -> Result<JsonWert, String> + Send + Sync>;

pub(crate) type Berichtquelle = Arc<dyn Fn(&str) -> Result<Option<JsonWert>, String> + Send + Sync>;

impl Part for Seite {
    type Level = Tier<5>;
    const NAME: &'static str = "Seite";
    const RULES: &'static [Rule<Self>] = &[
        Rule { text: "Der Seitenordner ist ein Ordner", holds: |seite| seite.wurzel.is_dir() },
        Rule { text: "Der Seitenordner enthält index.html", holds: |seite| seite.wurzel.join(Seite::START).is_file() },
        Rule {
            text: "Die Herkunftsprüfung, die Annahme und die Registrierung sind gültig",
            holds: |seite| {
                seite.herkunft.as_ref().is_none_or(|herkunft| herkunft.broken().is_empty())
                    && seite.annahme.as_ref().is_none_or(|annahme| annahme.broken().is_empty())
                    && seite.registrierung.as_ref().is_none_or(|registrierung| registrierung.broken().is_empty())
                    && seite.einlass.as_ref().is_none_or(|einlass| einlass.broken().is_empty())
            },
        },
        Rule { text: "Die Eilmeldungen sind gültig", holds: |seite| seite.push.as_ref().is_none_or(|push| push.broken().is_empty()) },
    ];
}

impl Interface for Seite {}

pub(crate) type Teile = (StatusCode, &'static str, Vec<u8>, &'static str);

impl Seite {
    const JSON: &'static str = "application/json; charset=utf-8";
    const HTML: &'static str = "text/html; charset=utf-8";
    const START: &'static str = "index.html";
    const STATUS: &'static str = "/api/status";
    const BERICHT: &'static str = "/api/bericht/";
    const KEIN_BERICHT: &'static str = "Diesen Bericht gibt es nicht.";
    const DATEI_CACHE: &'static str = "no-cache";
    const API_CACHE: &'static str = "no-store";
    const DATEIEN: &'static [(&'static str, &'static str, &'static str)] = &[
        ("/app.js", "app.js", "text/javascript; charset=utf-8"),
        ("/styles.css", "styles.css", "text/css; charset=utf-8"),
        ("/favicon.svg", "favicon.svg", "image/svg+xml"),
        ("/sprache/rust.svg", "sprache/rust.svg", "image/svg+xml"),
        ("/sprache/python.svg", "sprache/python.svg", "image/svg+xml"),
        ("/favicon.ico", "icons/favicon.ico", "image/x-icon"),
        ("/icons/apple-touch-icon.png", "icons/apple-touch-icon.png", "image/png"),
        ("/icons/android-chrome-192x192.png", "icons/android-chrome-192x192.png", "image/png"),
        ("/icons/android-chrome-512x512.png", "icons/android-chrome-512x512.png", "image/png"),
        ("/icons/maskable-icon-512x512.png", "icons/maskable-icon-512x512.png", "image/png"),
        ("/manifest.webmanifest", "manifest.webmanifest", "application/manifest+json"),
    ];
    const DIENSTE: &'static [(&'static str, &'static str, &'static str)] = &[("/sw.js", "sw.js", "text/javascript; charset=utf-8")];
    const ZERTIFIKATE: &'static [(&'static str, &'static str, &'static str)] = &[("/tower-ca.crt", "ca.crt", "application/x-x509-ca-cert")];
    const UNBEKANNT: &'static str = "Unbekannte Anfrage.";
    const NICHT_LESBAR: &'static str = "Die Daten konnten nicht gelesen werden. Details im Protokoll.";
    const LIVE: &'static str = "/api/live";
    const STROM: &'static str = "text/event-stream";
    const NICHT_ANGESCHLOSSEN: &'static str = "Diese Anfrage wird von der Rust-Seite noch nicht beantwortet.";

    fn neu(wurzel: PathBuf, zertifikate: PathBuf) -> Self {
        Self { wurzel, zertifikate, lage: None, berichte: None, puls: None, herkunft: None, annahme: None, registrierung: None, einlass: None, push: None, client: Client::ohne() }
    }

    fn mit_push(mut self, push: Push) -> Self {
        self.push = Some(Arc::new(push));
        self
    }

    fn mit_registrierung(mut self, registrierung: Registrierung) -> Self {
        self.registrierung = Some(Arc::new(registrierung));
        self
    }

    fn mit_einlass(mut self, einlass: Einlass) -> Self {
        self.einlass = Some(Arc::new(einlass));
        self
    }

    fn mit_annahme(mut self, herkunft: Herkunft, annahme: Annahme) -> Self {
        self.herkunft = Some(herkunft);
        self.annahme = Some(Arc::new(annahme));
        self
    }

    fn mit_client(mut self, client: Client) -> Self {
        self.client = client;
        self
    }

    fn angenommen(&self) -> bool {
        self.herkunft.is_some() && self.annahme.is_some()
    }

    async fn annehmen(&self, request: Request, adresse: &str) -> Zustellung {
        let nicht_angeschlossen = || (Self::fehlerteile(StatusCode::NOT_IMPLEMENTED, "not_implemented", Self::NICHT_ANGESCHLOSSEN), None);
        let (Some(herkunft), Some(annahme)) = (&self.herkunft, &self.annahme) else { return nicht_angeschlossen() };
        let (kopf, koerper) = request.into_parts();
        if let Some(abgelehnt) = herkunft.pruefen(adresse, &kopf.headers) {
            return (abgelehnt, None);
        }
        let daten = match herkunft.inhalt(&kopf.headers, koerper).await {
            Ok(daten) => daten,
            Err(abgelehnt) => return (abgelehnt, None),
        };
        let pfad = Self::bereinigt(kopf.uri.path());
        let sitzung = Cookies::get(&kopf.headers, Sitzungen::COOKIE);
        if let Some(befehl) = Einlass::befehl(pfad) {
            let Some(einlass) = &self.einlass else { return nicht_angeschlossen() };
            Einlass::log(befehl, &[("adresse", adresse)]);
            let (arbeit, adresse) = (Arc::clone(einlass), adresse.to_owned());
            return Self::zustellen(pfad, move || arbeit.ausfuehren(befehl, &daten, &adresse, sitzung.as_deref())).await;
        }
        if let Some(befehl) = Registrierung::befehl(pfad) {
            let Some(registrierung) = &self.registrierung else { return nicht_angeschlossen() };
            Registrierung::log(befehl, &[("adresse", adresse)]);
            let arbeit = Arc::clone(registrierung);
            return (Self::blockieren(pfad, move || arbeit.ausfuehren(befehl, &daten, sitzung.as_deref())).await, None);
        }
        if let Some(befehl) = Push::befehl(pfad) {
            let Some(push) = &self.push else { return nicht_angeschlossen() };
            Push::log(befehl, &[("adresse", adresse)]);
            let arbeit = Arc::clone(push);
            return (Self::blockieren(pfad, move || arbeit.ausfuehren(befehl, &daten, sitzung.as_deref())).await, None);
        }
        let Some(befehl) = Annahme::befehl(pfad) else { return (Self::fehlerteile(StatusCode::NOT_FOUND, "not_found", Self::UNBEKANNT), None) };
        Annahme::log(befehl, &[("adresse", adresse)]);
        let arbeit = Arc::clone(annahme);
        (Self::blockieren(pfad, move || arbeit.ausfuehren(befehl, &daten)).await, None)
    }

    async fn blockieren(pfad: &str, arbeit: impl FnOnce() -> Ergebnis + Send + 'static) -> Teile {
        Self::zustellen(pfad, move || arbeit().map(|teile| (teile, None))).await.0
    }

    async fn zustellen(pfad: &str, arbeit: impl FnOnce() -> Result<Zustellung, String> + Send + 'static) -> Zustellung {
        let fehler = match tokio::task::spawn_blocking(arbeit).await {
            Ok(Ok(zustellung)) => return zustellung,
            Ok(Err(fehler)) => fehler,
            Err(fehler) => fehler.to_string(),
        };
        Self::log("fehler", &[("wo", pfad), ("ergebnis", &fehler)]);
        (Self::fehlerteile(StatusCode::INTERNAL_SERVER_ERROR, "server", Annahme::UNGEKLAPPT), None)
    }

    fn mit_lage(mut self, lage: Lieferant) -> Self {
        let messer = Arc::clone(&lage);
        self.puls = Some(Puls::neu(Arc::new(move || messer().map(|daten| Puls::abdruck(&daten)))));
        self.lage = Some(lage);
        self
    }

    fn mit_berichten(mut self, berichte: Berichtquelle) -> Self {
        self.berichte = Some(berichte);
        self
    }

    async fn status(&self) -> Teile {
        let Some(lage) = self.lage.clone() else { return Self::fehlerteile(StatusCode::NOT_FOUND, "not_found", Self::UNBEKANNT) };
        Self::beantworten(Self::STATUS, move || lage().map(Some)).await
    }

    async fn bericht(&self, pfad: &str, name: &str) -> Teile {
        let Some(berichte) = self.berichte.clone() else { return Self::fehlerteile(StatusCode::NOT_FOUND, "not_found", Self::UNBEKANNT) };
        let name = name.to_owned();
        Self::beantworten(pfad, move || berichte(&name)).await
    }

    async fn beantworten(wo: &str, arbeit: impl FnOnce() -> Result<Option<JsonWert>, String> + Send + 'static) -> Teile {
        let fehler = match tokio::task::spawn_blocking(arbeit).await {
            Ok(Ok(Some(wert))) => return (StatusCode::OK, Self::JSON, JsonSchreiber::ZEILE.text(&wert).into_bytes(), Self::API_CACHE),
            Ok(Ok(None)) => return Self::fehlerteile(StatusCode::NOT_FOUND, "not_found", Self::KEIN_BERICHT),
            Ok(Err(fehler)) => fehler,
            Err(fehler) => fehler.to_string(),
        };
        Self::log("fehler", &[("wo", wo), ("ergebnis", &fehler)]);
        Self::fehlerteile(StatusCode::INTERNAL_SERVER_ERROR, "server", Self::NICHT_LESBAR)
    }

    fn berichtname(pfad: &str) -> Option<&str> {
        pfad.strip_prefix(Self::BERICHT).filter(|name| !name.is_empty() && name.bytes().all(|zeichen| zeichen.is_ascii_lowercase() || zeichen.is_ascii_digit() || zeichen == b'-'))
    }

    fn fehler(code: &str, text: &str) -> Vec<u8> {
        let innen = JsonWert::Tafel(vec![("code".into(), JsonWert::Text(code.into())), ("message".into(), JsonWert::Text(text.into()))]);
        JsonSchreiber::ZEILE.text(&JsonWert::Tafel(vec![("error".into(), innen)])).into_bytes()
    }

    fn fehlerteile(status: StatusCode, code: &str, text: &str) -> Teile {
        (status, Self::JSON, Self::fehler(code, text), Self::API_CACHE)
    }

    fn quelle(&self, pfad: &str) -> Option<(PathBuf, &'static str)> {
        let finden = |tafel: &'static [(&'static str, &'static str, &'static str)], ordner: &Path| tafel.iter().find(|(url, _, _)| *url == pfad).map(|(_, datei, typ)| (ordner.join(datei), *typ));
        finden(Self::DATEIEN, &self.wurzel).or_else(|| finden(Self::DIENSTE, &self.wurzel)).or_else(|| finden(Self::ZERTIFIKATE, &self.zertifikate))
    }

    async fn lesen(&self, pfad: &str, datei: PathBuf, typ: &'static str) -> Teile {
        let gelesen = tokio::task::spawn_blocking(move || fs::read(datei)).await.map_err(|fehler| fehler.to_string()).and_then(|gelesen| gelesen.map_err(|fehler| fehler.to_string()));
        match gelesen {
            Ok(inhalt) => (StatusCode::OK, typ, inhalt, Self::DATEI_CACHE),
            Err(fehler) => {
                Self::log("fehler", &[("wo", pfad), ("ergebnis", &fehler)]);
                Self::fehlerteile(StatusCode::INTERNAL_SERVER_ERROR, "server", Self::NICHT_LESBAR)
            }
        }
    }

    pub(crate) fn bereinigt(pfad: &str) -> &str {
        if pfad.starts_with("//") { &pfad[pfad.len() - pfad.trim_start_matches('/').len() - 1..] } else { pfad }
    }

    async fn ausliefern(&self, methode: &Method, pfad: &str) -> Teile {
        if !matches!(*methode, Method::GET | Method::HEAD) {
            return Self::fehlerteile(StatusCode::NOT_IMPLEMENTED, "not_implemented", Self::NICHT_ANGESCHLOSSEN);
        }
        let pfad = Self::bereinigt(pfad);
        if let Some((datei, typ)) = self.quelle(pfad) {
            return self.lesen(pfad, datei, typ).await;
        }
        if pfad == Self::STATUS && self.lage.is_some() {
            return self.status().await;
        }
        if let Some(name) = Self::berichtname(pfad).filter(|_| self.berichte.is_some()) {
            return self.bericht(pfad, name).await;
        }
        if pfad.starts_with("/api/") {
            return Self::fehlerteile(StatusCode::NOT_FOUND, "not_found", Self::UNBEKANNT);
        }
        self.lesen(pfad, self.wurzel.join(Self::START), Self::HTML).await
    }
}

#[derive(Clone)]
pub(crate) struct Kundenadresse(String);

pub(crate) struct Seitenanfrage;

impl Seitenanfrage {
    const SERVER: &'static str = "tower";
    const KOPF: &'static [(&'static str, &'static str)] = &[
        (
            "content-security-policy",
            "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; manifest-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
        ),
        ("strict-transport-security", "max-age=31536000"),
        ("x-content-type-options", "nosniff"),
        ("referrer-policy", "no-referrer"),
        ("x-frame-options", "DENY"),
        ("x-robots-tag", "noindex, nofollow"),
        ("cross-origin-opener-policy", "same-origin"),
        ("cross-origin-resource-policy", "same-origin"),
        ("permissions-policy", "camera=(), microphone=(), geolocation=()"),
    ];

    const FEHLERSEITE: &'static str = "<!DOCTYPE HTML>\n<html lang=\"en\">\n    <head>\n        <meta charset=\"utf-8\">\n        <style type=\"text/css\">\n            :root {\n                color-scheme: light dark;\n            }\n        </style>\n        <title>Error response</title>\n    </head>\n    <body>\n        <h1>Error response</h1>\n        <p>Error code: 501</p>\n        <p>Message: {nachricht}.</p>\n        <p>Error code explanation: 501 - Server does not support this operation.</p>\n    </body>\n</html>\n";

    fn unterstuetzt(methode: &Method) -> bool {
        matches!(*methode, Method::GET | Method::HEAD | Method::POST)
    }

    fn nicht_unterstuetzt(methode: &Method) -> Response {
        let name = methode.as_str();
        let darstellung = if name.contains('\'') { format!("\"{name}\"") } else { format!("'{name}'") };
        let nachricht = format!("Unsupported method ({darstellung})").replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;");
        let inhalt = Self::FEHLERSEITE.replace("{nachricht}", &nachricht);
        let laenge = inhalt.len();
        let mut antwort = Response::new(Body::from(inhalt));
        *antwort.status_mut() = StatusCode::NOT_IMPLEMENTED;
        let kopf = antwort.headers_mut();
        kopf.insert(header::CONTENT_TYPE, HeaderValue::from_static("text/html;charset=utf-8"));
        kopf.insert(header::CONTENT_LENGTH, HeaderValue::from(laenge));
        antwort
    }

    fn senden(methode: &Method, (status, typ, inhalt, cache): Teile) -> Response {
        let laenge = inhalt.len();
        let mut antwort = Response::new(if *methode == Method::HEAD { Body::empty() } else { Body::from(inhalt) });
        *antwort.status_mut() = status;
        let kopf = antwort.headers_mut();
        kopf.insert(header::CONTENT_TYPE, HeaderValue::from_static(typ));
        kopf.insert(header::CACHE_CONTROL, HeaderValue::from_static(cache));
        kopf.insert(header::CONTENT_LENGTH, HeaderValue::from(laenge));
        antwort
    }

    fn zustellen(methode: &Method, (teile, cookie): Zustellung) -> Response {
        let mut antwort = Self::senden(methode, teile);
        let Some(cookie) = cookie else { return antwort };
        match HeaderValue::from_str(&cookie) {
            Ok(wert) => {
                antwort.headers_mut().insert(header::SET_COOKIE, wert);
                antwort
            }
            Err(fehler) => {
                Self::log("fehler", &[("wo", "Set-Cookie"), ("ergebnis", &fehler.to_string())]);
                Self::senden(methode, Seite::fehlerteile(StatusCode::INTERNAL_SERVER_ERROR, "server", Seite::NICHT_LESBAR))
            }
        }
    }

    fn strom(puls: &Arc<Puls>) -> Response {
        let Some(koerper) = puls.lauschen() else {
            return Self::senden(&Method::GET, Seite::fehlerteile(StatusCode::SERVICE_UNAVAILABLE, "busy", Puls::BESETZT));
        };
        let mut antwort = Response::new(koerper);
        let kopf = antwort.headers_mut();
        kopf.insert(header::CONTENT_TYPE, HeaderValue::from_static(Seite::STROM));
        kopf.insert(header::CACHE_CONTROL, HeaderValue::from_static(Seite::API_CACHE));
        antwort
    }

    fn abgestuerzt(_: Box<dyn Any + Send + 'static>) -> Response {
        Self::senden(&Method::GET, Seite::fehlerteile(StatusCode::INTERNAL_SERVER_ERROR, "server", Seite::NICHT_LESBAR))
    }

    fn adresse(request: &Request) -> String {
        request.extensions().get::<Kundenadresse>().map_or_else(|| Log::LEER.to_string(), |kunde| kunde.0.clone())
    }

    async fn anwenden(State(client): State<Client>, mut request: Request, next: Next) -> Response {
        let beginn = Instant::now();
        let adresse = client.ip(request.headers(), request.extensions().get::<ConnectInfo<SocketAddr>>());
        request.extensions_mut().insert(Kundenadresse(adresse.clone()));
        let methode = request.method().clone();
        let pfad = request.uri().path().to_string();
        let mut antwort = next.run(request).await;
        let kopf = antwort.headers_mut();
        for (name, wert) in Self::KOPF.iter().filter(|_| Self::unterstuetzt(&methode)) {
            kopf.insert(HeaderName::from_static(name), HeaderValue::from_static(wert));
        }
        kopf.insert(header::SERVER, HeaderValue::from_static(Self::SERVER));
        Self::log(methode.as_str(), &[("wo", &pfad), ("dauer", &format!("{:.1} ms", beginn.elapsed().as_secs_f64() * 1000.0)), ("ergebnis", antwort.status().as_str()), ("adresse", &adresse)]);
        antwort
    }
}

pub(crate) struct Bedienung;

impl Bedienung {
    fn router(seite: Seite) -> Router {
        let (client, einlass) = (seite.client.clone(), seite.einlass.clone());
        let router = Router::new().fallback(Self::bedienen).with_state(Arc::new(seite));
        let router = match einlass {
            Some(einlass) => router.layer(middleware::from_fn_with_state(einlass, Einlass::verlangen)),
            None => router,
        };
        Self::umhuellen(router, client)
    }

    fn umhuellen(router: Router, client: Client) -> Router {
        router.layer(CatchPanicLayer::custom(Seitenanfrage::abgestuerzt)).layer(middleware::from_fn_with_state(client, Seitenanfrage::anwenden))
    }

    async fn bedienen(State(seite): State<Arc<Seite>>, request: Request) -> Response {
        if *request.method() == Method::GET
            && request.uri().path() == Seite::LIVE
            && let Some(puls) = &seite.puls
        {
            return Seitenanfrage::strom(puls);
        }
        if *request.method() == Method::POST && seite.angenommen() {
            let adresse = Seitenanfrage::adresse(&request);
            return Seitenanfrage::zustellen(&Method::POST, seite.annehmen(request, &adresse).await);
        }
        if !Seitenanfrage::unterstuetzt(request.method()) {
            return Seitenanfrage::nicht_unterstuetzt(request.method());
        }
        let teile = seite.ausliefern(request.method(), request.uri().path()).await;
        Seitenanfrage::senden(request.method(), teile)
    }

    async fn starten<P: Prozess + Send + Sync>(adresse: &str, seite: Seite, zertifikat: Zertifikat<P>) -> Result<(), String> {
        let gebrochen = seite.broken();
        if !gebrochen.is_empty() {
            return Err(format!("Seite ungültig: {}.", gebrochen.join("; ")));
        }
        let gebrochen = zertifikat.broken();
        if !gebrochen.is_empty() {
            return Err(format!("Zertifikat ungültig: {}.", gebrochen.join("; ")));
        }
        let tcp = tokio::net::TcpListener::bind(adresse).await.map_err(|fehler| format!("Adresse nicht verfügbar ({adresse}): {fehler}"))?;
        let kontext = Arc::new(TlsKontext::neu(zertifikat));
        kontext.annehmer().await.map_err(|fehler| format!("Zertifikat nicht ladbar: {fehler}"))?;
        let listener = TlsListener::starten(tcp, kontext).map_err(|fehler| format!("Adresse nicht verfügbar ({adresse}): {fehler}"))?;
        Self::log("start", &[("wo", adresse), ("ergebnis", "Seite lauscht über TLS")]);
        Self::dienen(listener, Self::router(seite), Self::abschalten()).await
    }

    async fn dienen<L: Listener<Addr = SocketAddr>>(listener: L, router: Router, ende: impl std::future::Future<Output = ()> + Send + 'static) -> Result<(), String> {
        axum::serve(listener.tap_io(|_| {}), router.into_make_service_with_connect_info::<SocketAddr>())
            .with_graceful_shutdown(ende)
            .await
            .map_err(|fehler| format!("Server beendet mit Fehler: {fehler}"))
    }

    pub(crate) async fn abschalten() {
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

pub(crate) struct SeiteBefehl;

impl SeiteBefehl {
    const USAGE: &'static str = "Aufruf: werft seite";
    const ADRESSE: &'static str = "0.0.0.0";
    pub(crate) const OHNE_ANMELDUNG: &'static str = "WERFT_OHNE_ANMELDUNG";
    pub(crate) const OHNE_WERT: &'static str = "nur-vergleichstest";

    pub(crate) fn anmeldung_gilt(umgebung: Option<&str>) -> bool {
        umgebung != Some(Self::OHNE_WERT)
    }

    fn zertifikat_pruefen(ort: &Ort, zertifikat: &Zertifikat) -> Result<(), String> {
        if zertifikat.sicherstellen().map_err(|fehler| format!("Zertifikat konnte nicht erneuert werden: {fehler}"))? {
            Self::log("zertifikat", &[("ergebnis", "Zertifikat der Seite erneuert")]);
            Annahme::tagebuch_fuer(ort).schreiben("system", "Zertifikat der Seite erneuert", "").map_err(|fehler| format!("Tagebuch nicht geschrieben: {fehler}"))?;
        }
        Ok(())
    }

    pub(crate) fn run(args: &[String], _: &mut dyn io::Write) -> Result<i32, String> {
        if !args.is_empty() {
            return Err(Self::USAGE.into());
        }
        let ort = Ort::umgebung()?;
        let zertifikat = Zertifikat::fuer(&ort);
        Self::zertifikat_pruefen(&ort, &zertifikat)?;
        let lage = Arc::new(Lage::fuer(&ort));
        let (ordner, fuer_status, fuer_chat) = (ort.seite(), lage.clone(), lage.clone());
        let einstellungen = Einstellungen::lesen(&ort.wurzel().join(Ort::EINSTELLUNGEN.trim_start_matches('/')));
        let passkeys = ort.wurzel().join(Ort::PASSKEYS.trim_start_matches('/'));
        let sitzungen = Arc::new(Sitzungen::neu());
        let registrierung = Registrierung::aus(&einstellungen, Passkeys::an(&passkeys), Arc::clone(&sitzungen));
        let push = Push::aus(&ort, Arc::clone(&sitzungen));
        let einlass = Einlass::aus(&einstellungen, Passkeys::an(&passkeys), sitzungen);
        let seite = Seite::neu(ort.seite(), ort.tls().to_path_buf())
            .mit_client(Client::aus(&einstellungen))
            .mit_push(push)
            .mit_lage(Arc::new(move || fuer_status.status(&ordner)))
            .mit_berichten(Arc::new(move |name| lage.bericht(name)))
            .mit_annahme(Herkunft::aus(einstellungen), Annahme::fuer(&ort).mit_diensten(Dienste::fuer(&ort, Arc::new(move || fuer_chat.lage()))));
        let seite = if Self::anmeldung_gilt(env::var(Self::OHNE_ANMELDUNG).ok().as_deref()) {
            seite.mit_einlass(einlass)
        } else {
            Self::log("ohne_anmeldung", &[("ergebnis", "ACHTUNG: Die Seite verlangt keine Sitzung, nur für den Vergleichstest")]);
            seite
        };
        let seite = match registrierung {
            Ok(registrierung) => seite.mit_registrierung(registrierung),
            Err(grund) => {
                Self::log("passkeys_aus", &[("grund", &grund)]);
                seite
            }
        };
        let adresse = format!("{}:{}", Self::ADRESSE, ort.port());
        let laufzeit = tokio::runtime::Handle::try_current().map_err(|fehler| format!("Keine Laufzeit: {fehler}"))?;
        tokio::task::block_in_place(|| laufzeit.block_on(Bedienung::starten(&adresse, seite, zertifikat)))?;
        Ok(0)
    }
}

pub(crate) struct TlsStand {
    geprueft: Instant,
    stempel: Option<SystemTime>,
    annehmer: Option<TlsAcceptor>,
}

pub(crate) struct TlsKontext<P: Prozess + Send + Sync = Prozesse> {
    zertifikat: Zertifikat<P>,
    stand: Mutex<TlsStand>,
    takt: Duration,
}

impl<P: Prozess + Send + Sync> Part for TlsKontext<P> {
    type Level = Tier<5>;
    const NAME: &'static str = "TlsKontext";
    const RULES: &'static [Rule<Self>] =
        &[Rule { text: "Die Prüfung des Zertifikats liegt höchstens einen Tag auseinander", holds: |kontext| !kontext.takt.is_zero() && kontext.takt <= TlsKontext::<P>::TAG }];
}

impl<P: Prozess + Send + Sync> Interface for TlsKontext<P> {}

impl<P: Prozess + Send + Sync> TlsKontext<P> {
    const TAG: Duration = Duration::from_secs(86_400);

    fn neu(zertifikat: Zertifikat<P>) -> Self {
        let stand = TlsStand { geprueft: Instant::now(), stempel: None, annehmer: None };
        Self { zertifikat, stand: Mutex::new(stand), takt: Self::TAG }
    }

    fn vorbereiten(&self, stand: &mut TlsStand) {
        if stand.geprueft.elapsed() <= self.takt {
            return;
        }
        stand.geprueft = Instant::now();
        match self.zertifikat.sicherstellen() {
            Ok(true) => Self::log("erneuert", &[("ergebnis", "Serverzertifikat erneuert")]),
            Ok(false) => {}
            Err(fehler) => Self::log("erneuern", &[("ergebnis", &format!("Zertifikat konnte nicht erneuert werden: {fehler}"))]),
        }
    }

    fn nachladen(&self, stand: &mut TlsStand) {
        let geladen = self.zertifikat.stempel().map_err(|fehler| fehler.to_string()).and_then(|stempel| {
            if stand.stempel == Some(stempel) && stand.annehmer.is_some() {
                return Ok(None);
            }
            self.zertifikat.konfiguration().map(|konfiguration| Some((stempel, TlsAcceptor::from(Arc::new(konfiguration)))))
        });
        match geladen {
            Ok(Some((stempel, annehmer))) => {
                (stand.stempel, stand.annehmer) = (Some(stempel), Some(annehmer));
                Self::log("geladen", &[("wo", &self.zertifikat.text("server.crt")), ("ergebnis", "Zertifikat neu geladen")]);
            }
            Ok(None) => {}
            Err(fehler) => Self::log("laden", &[("wo", &self.zertifikat.text("server.crt")), ("ergebnis", &fehler)]),
        }
    }

    fn aktuell(&self) -> Result<TlsAcceptor, String> {
        let mut stand = self.stand.lock().unwrap_or_else(PoisonError::into_inner);
        self.vorbereiten(&mut stand);
        self.nachladen(&mut stand);
        stand.annehmer.clone().ok_or_else(|| "Es ist kein ladbares Zertifikat vorhanden".to_string())
    }

    async fn annehmer(self: &Arc<Self>) -> Result<TlsAcceptor, String> {
        let kontext = Arc::clone(self);
        tokio::task::spawn_blocking(move || kontext.aktuell()).await.map_err(|fehler| fehler.to_string())?
    }
}

pub(crate) struct TlsListener {
    angenommen: tokio::sync::mpsc::Receiver<(TlsStrom, SocketAddr)>,
    adresse: SocketAddr,
}

pub(crate) type TlsStrom = tokio_rustls::server::TlsStream<tokio::net::TcpStream>;

impl Listener for TlsListener {
    type Io = TlsStrom;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        match self.angenommen.recv().await {
            Some(verbindung) => verbindung,
            None => std::future::pending().await,
        }
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        Ok(self.adresse)
    }
}

impl TlsListener {
    const HANDSCHLAG: Duration = Duration::from_secs(10);
    const ATEMPAUSE: Duration = Duration::from_millis(100);
    const WARTESCHLANGE: usize = 128;

    fn starten<P: Prozess + Send + Sync>(tcp: tokio::net::TcpListener, kontext: Arc<TlsKontext<P>>) -> io::Result<Self> {
        let adresse = tcp.local_addr()?;
        let (sender, angenommen) = tokio::sync::mpsc::channel(Self::WARTESCHLANGE);
        tokio::spawn(Self::annehmen(tcp, kontext, sender));
        Ok(Self { angenommen, adresse })
    }

    async fn annehmen<P: Prozess + Send + Sync>(tcp: tokio::net::TcpListener, kontext: Arc<TlsKontext<P>>, sender: tokio::sync::mpsc::Sender<(TlsStrom, SocketAddr)>) {
        loop {
            tokio::select! {
                () = sender.closed() => break,
                angenommen = tcp.accept() => match angenommen {
                    Ok((strom, adresse)) => {
                        tokio::spawn(Self::handschlag(strom, adresse, Arc::clone(&kontext), sender.clone(), Self::HANDSCHLAG));
                    }
                    Err(fehler) => {
                        Self::log("annehmen", &[("ergebnis", &fehler.to_string())]);
                        tokio::time::sleep(Self::ATEMPAUSE).await;
                    }
                }
            }
        }
    }

    async fn handschlag<P: Prozess + Send + Sync>(
        strom: tokio::net::TcpStream,
        adresse: SocketAddr,
        kontext: Arc<TlsKontext<P>>,
        sender: tokio::sync::mpsc::Sender<(TlsStrom, SocketAddr)>,
        frist: Duration,
    ) {
        let beginn = Instant::now();
        let ergebnis = tokio::time::timeout(frist, async {
            let annehmer = kontext.annehmer().await?;
            annehmer.accept(strom).await.map_err(|fehler| fehler.to_string())
        })
        .await
        .unwrap_or_else(|_| Err(format!("Zeitlimit {} ms überschritten", frist.as_millis())));
        match ergebnis {
            Ok(tls) => {
                let _ = sender.send((tls, adresse)).await;
            }
            Err(fehler) => Self::log("handschlag", &[("wo", &adresse.ip().to_string()), ("dauer", &format!("{:.1} ms", beginn.elapsed().as_secs_f64() * 1000.0)), ("ergebnis", &fehler)]),
        }
    }
}

parts!(Interface = 5: PulsZustand, Hoerer, Kundenadresse, Seitenanfrage, Bedienung, SeiteBefehl, TlsStand, TlsListener);

#[cfg(test)]
pub(crate) mod tests {
    use crate::fundament::tests::Netzattrappe;

    pub(crate) mod server {
        use std::{
            fs,
            io::{Read, Write},
            net::{SocketAddr, TcpStream},
            path::{Path, PathBuf},
        };

        use axum::{
            Router,
            body::Body,
            extract::ConnectInfo,
            http::{HeaderMap, HeaderValue, Method, Request, StatusCode, header},
            routing::get,
        };
        use http_body_util::BodyExt;
        use tower::ServiceExt;

        use std::{sync::Arc, time::Duration};

        use crate::{
            Annahme, Antwort as Netzantwort, Bedienung, Client, Command, Dienste, Einstellungen, Foundation, Herkunft, JsonLeser, JsonWert, Ki, KiAntwort, KiFrage, KiHilfe, Kiorte, Messer,
            Netzfehler, Ort, Part, Prozesse, Puls, Seite, SeiteBefehl, Seitenanfrage, Tagebuch, Tier, TlsKontext, TlsListener, Werft, Zertifikat,
        };

        use crate::fundament::tests::{Kiattrappe, Netzattrappe, Opensslattrappe, fundament::mitschreiben};

        struct Geteiltki(Arc<Kiattrappe>);

        impl Part for Geteiltki {
            type Level = Tier<1>;
            const NAME: &'static str = "Geteiltki";
        }

        impl Foundation for Geteiltki {}

        impl Ki for Geteiltki {
            fn fragen(&self, frage: &KiFrage, schluessel: &str) -> KiAntwort {
                Ki::fragen(&*self.0, frage, schluessel)
            }
        }

        const UNBEKANNT: &str = r#"{"error": {"code": "not_found", "message": "Unbekannte Anfrage."}}"#;
        const NICHT_LESBAR: &str = r#"{"error": {"code": "server", "message": "Die Daten konnten nicht gelesen werden. Details im Protokoll."}}"#;

        fn inhalt(url: &str) -> Vec<u8> {
            format!("Inhalt von {url} mit Umlaut ä").into_bytes()
        }

        fn aufbauen(name: &str) -> (PathBuf, PathBuf) {
            let wurzel = crate::fundament::tests::ordner(name);
            let zertifikate = wurzel.join("tls");
            fs::create_dir_all(&zertifikate).expect("TLS");
            let seite = wurzel.join("seite");
            for (url, datei, _) in Seite::DATEIEN.iter().chain(Seite::DIENSTE) {
                let ziel = seite.join(datei);
                fs::create_dir_all(ziel.parent().expect("Ordner")).expect("Unterordner");
                fs::write(ziel, inhalt(url)).expect("Datei");
            }
            fs::write(seite.join("index.html"), inhalt("index")).expect("Index");
            fs::write(zertifikate.join("ca.crt"), inhalt("/tower-ca.crt")).expect("Zertifikat");
            (seite, zertifikate)
        }

        fn router(name: &str) -> (Router, PathBuf, PathBuf) {
            let (seite, zertifikate) = aufbauen(name);
            (Bedienung::router(Seite::neu(seite.clone(), zertifikate.clone())), seite, zertifikate)
        }

        async fn holen(router: &Router, methode: Method, pfad: &str) -> (StatusCode, HeaderMap, Vec<u8>) {
            let antwort = router.clone().oneshot(Request::builder().method(methode).uri(pfad).body(Body::empty()).expect("Anfrage")).await.expect("Antwort");
            let (kopf, koerper) = antwort.into_parts();
            (kopf.status, kopf.headers, koerper.collect().await.expect("Körper").to_bytes().to_vec())
        }

        fn wert<'a>(kopf: &'a HeaderMap, name: &str) -> &'a str {
            kopf.get(name).and_then(|wert| wert.to_str().ok()).unwrap_or_else(|| panic!("Kopf {name} fehlt"))
        }

        fn sicherheitskoepfe(kopf: &HeaderMap) {
            for (name, soll) in Seitenanfrage::KOPF {
                assert_eq!(wert(kopf, name), *soll, "{name}");
            }
            assert_eq!(wert(kopf, "server"), "tower");
        }

        #[tokio::test]
        async fn dateien_kommen_mit_typ_inhalt_und_koepfen() {
            let (router, _, _) = router("server-dateien");
            let tafel = Seite::DATEIEN.iter().chain(Seite::DIENSTE).chain(Seite::ZERTIFIKATE);
            let mut zahl = 0;
            for (url, _, typ) in tafel {
                let (status, kopf, koerper) = holen(&router, Method::GET, url).await;
                assert_eq!(status, StatusCode::OK, "{url}");
                assert_eq!(koerper, inhalt(url), "{url}");
                assert_eq!(wert(&kopf, "content-type"), *typ, "{url}");
                assert_eq!(wert(&kopf, "cache-control"), "no-cache", "{url}");
                assert_eq!(wert(&kopf, "content-length"), koerper.len().to_string(), "{url}");
                sicherheitskoepfe(&kopf);
                zahl += 1;
            }
            assert_eq!(zahl, 13);
            let (_, _, mit_frage) = holen(&router, Method::GET, "/app.js?v=3").await;
            assert_eq!(mit_frage, inhalt("/app.js"));
        }

        fn seite_lesen(datei: &str) -> String {
            fs::read_to_string(crate::fundament::tests::Quelle::wurzel().join("strecke/seite").join(datei)).unwrap_or_else(|fehler| panic!("{datei}: {fehler}"))
        }

        #[test]
        fn die_seite_im_repo_hat_alle_ausgelieferten_dateien() {
            let seite = crate::fundament::tests::Quelle::wurzel().join("strecke/seite");
            for (url, datei, _) in Seite::DATEIEN.iter().chain(Seite::DIENSTE) {
                assert!(seite.join(datei).is_file(), "{url} wird ausgeliefert, aber {datei} fehlt in strecke/seite");
            }
            assert!(!seite.join("irgendwas-fehlt.js").is_file(), "Gegenprobe: eine fehlende Datei fällt auf");
        }

        #[test]
        fn das_manifest_macht_die_seite_installierbar() {
            let manifest = JsonLeser::lesen(seite_lesen("manifest.webmanifest").as_bytes()).expect("Manifest ist JSON");
            let text = |name: &str| match manifest.feld(name) {
                Some(JsonWert::Text(wert)) => wert.clone(),
                _ => String::new(),
            };
            for feld in ["id", "name", "short_name", "start_url", "scope", "background_color", "theme_color", "description"] {
                assert!(!text(feld).is_empty(), "{feld} fehlt");
            }
            assert_eq!(text("display"), "standalone");
            assert_eq!(text("start_url"), "/");
            let Some(JsonWert::Liste(symbole)) = manifest.feld("icons") else { panic!("icons fehlt") };
            let symbol = |groesse: &str, zweck: &str| {
                symbole.iter().any(|eintrag| {
                    let feld = |name: &str| match eintrag.feld(name) {
                        Some(JsonWert::Text(wert)) => wert.clone(),
                        _ => String::new(),
                    };
                    feld("sizes") == groesse && feld("purpose") == zweck && feld("type") == "image/png" && Seite::DATEIEN.iter().any(|(url, _, _)| *url == feld("src"))
                })
            };
            assert!(symbol("192x192", "any"), "192er Symbol fehlt oder wird nicht ausgeliefert");
            assert!(symbol("512x512", "any"), "512er Symbol fehlt oder wird nicht ausgeliefert");
            assert!(symbol("512x512", "maskable"), "maskierbares Symbol fehlt oder wird nicht ausgeliefert");
            assert!(!symbol("64x64", "any"), "Gegenprobe: ein nicht vorhandenes Symbol wird nicht gefunden");
        }

        #[test]
        fn der_dienst_empfaengt_eilmeldungen_und_oeffnet_die_seite_beim_klick() {
            let dienst = seite_lesen("sw.js");
            for erwartet in ["addEventListener('push'", "addEventListener('notificationclick'", "showNotification(", "clients.openWindow(", "clients.matchAll(", "skipWaiting", "clients.claim"] {
                assert!(dienst.contains(erwartet), "sw.js: {erwartet} fehlt");
            }
            let ereignisse: Vec<&str> = crate::Ereignis::ALLE.iter().map(|ereignis| ereignis.kennung()).collect();
            assert!(ereignisse.contains(&"auftrag_fertig") && dienst.contains("'auftrag_fertig'"), "ruhig ist nur der fertige Auftrag");
            for feld in ["titel", "text", "ereignis", "projekt", "marke"] {
                assert!(dienst.contains(feld), "sw.js liest das Feld {feld} der Nutzlast nicht");
                assert!(
                    crate::Eilmeldung::neu(crate::Ereignis::AuftragFertig, "p", "t").nutzlast().windows(feld.len() + 2).any(|stueck| stueck == format!("\"{feld}\"").as_bytes()),
                    "die Nutzlast hat kein Feld {feld}"
                );
            }
            assert!(!dienst.contains("title="), "kein title-Attribut");
        }

        #[test]
        fn die_seite_spricht_jeden_befehl_der_anmeldung_und_der_eilmeldungen() {
            let app = seite_lesen("app.js");
            let alle: Vec<(&str, &str)> = crate::Registrierung::BEFEHLE.iter().chain(crate::Einlass::BEFEHLE).chain(crate::Push::BEFEHLE).copied().collect();
            assert_eq!(alle.len(), 8);
            for (pfad, befehl) in alle {
                let kurz = pfad.strip_prefix("/api").expect("unter /api");
                assert!(app.contains(&format!("'{kurz}'")), "app.js ruft {befehl} ({pfad}) nicht auf");
            }
            assert!(!app.contains("'/anmeldung/gibtsnicht'"), "Gegenprobe: ein erfundener Pfad kommt nicht vor");
            for befehl in ["anmeldung.abmelden", "eilmeldung.umschalten"] {
                assert!(app.contains(&format!("'{befehl}'")), "{befehl} fehlt im Befehlsregister");
                assert!(app.contains(&format!("action: '{befehl}'")), "{befehl} hat keinen Knopf");
            }
            assert!(app.contains("static worker = '/sw.js'"), "der Dienst wird nicht angemeldet");
            assert!(app.contains("this.passkey.required()"), "die Anmeldeansicht erscheint nur, wenn der Server eine Sitzung verlangt");
            assert!(app.contains("push.state === null ? null"), "der Knopf erscheint nur, wenn der Server Eilmeldungen meldet");
        }

        #[tokio::test]
        async fn typen_wie_in_python() {
            let python = fs::read_to_string(crate::fundament::tests::Quelle::wurzel().join("strecke/strecke.py")).expect("strecke.py");
            for (url, datei, typ) in Seite::DATEIEN {
                assert!(python.contains(&format!("\"{url}\": (\"{datei}\", \"{typ}\")")), "{url} weicht von strecke.py ab");
            }
            let (url, _, typ) = Seite::ZERTIFIKATE[0];
            assert!(python.contains(&format!("\"{url}\": (str(Ort.TLS / \"ca.crt\"), \"{typ}\")")));
            for (name, wert) in Seitenanfrage::KOPF {
                let alt = name.split('-').map(|teil| format!("{}{}", teil[..1].to_uppercase(), &teil[1..])).collect::<Vec<_>>().join("-");
                if *name == "content-security-policy" {
                    assert!(python.contains(&format!("\"{alt}\": \"default-src 'none'; ")));
                    for regel in wert.split("; ") {
                        assert!(python.contains(regel), "{regel} weicht von strecke.py ab");
                    }
                } else {
                    assert!(python.contains(&format!("\"{alt}\": \"{wert}\"")), "{name} weicht von strecke.py ab");
                }
            }
        }

        #[tokio::test]
        async fn rueckfall_liefert_index_fuer_jeden_anderen_pfad() {
            let (router, _, _) = router("server-rueckfall");
            for pfad in ["/", "/kunden/42", "/kunden/42?x=1", "/api", "/app.js/", "/index.html", "/fehlt.css", "/api?x=1"] {
                let (status, kopf, koerper) = holen(&router, Method::GET, pfad).await;
                assert_eq!(status, StatusCode::OK, "{pfad}");
                assert_eq!(koerper, inhalt("index"), "{pfad}");
                assert_eq!(wert(&kopf, "content-type"), "text/html; charset=utf-8", "{pfad}");
                assert_eq!(wert(&kopf, "cache-control"), "no-cache", "{pfad}");
                sicherheitskoepfe(&kopf);
            }
        }

        #[tokio::test]
        async fn fuehrende_schraegstriche_werden_wie_in_python_zusammengezogen() {
            let (router, _, _) = router("server-schraegstriche");
            for (pfad, status, soll) in [
                ("//app.js", StatusCode::OK, inhalt("/app.js")),
                ("////app.js?v=1", StatusCode::OK, inhalt("/app.js")),
                ("//api/x", StatusCode::NOT_FOUND, UNBEKANNT.as_bytes().to_vec()),
                ("//", StatusCode::OK, inhalt("index")),
            ] {
                let (gefunden, _, koerper) = holen(&router, Method::GET, pfad).await;
                assert_eq!((gefunden, koerper), (status, soll), "{pfad}");
            }
            assert_eq!(Seite::bereinigt("/a//b"), "/a//b");
            assert_eq!(Seite::bereinigt("///"), "/");
            assert_eq!(Seite::bereinigt("/"), "/");
        }

        #[tokio::test]
        async fn unbekannte_api_antwortet_404_im_fehlerformat() {
            let (router, _, _) = router("server-api");
            for pfad in ["/api/gibtsnicht", "/api/", "/api/status/x", "/api/live/x?a=b"] {
                let (status, kopf, koerper) = holen(&router, Method::GET, pfad).await;
                assert_eq!(status, StatusCode::NOT_FOUND, "{pfad}");
                assert_eq!(String::from_utf8(koerper).expect("UTF-8"), UNBEKANNT, "{pfad}");
                assert_eq!(wert(&kopf, "content-type"), "application/json; charset=utf-8");
                assert_eq!(wert(&kopf, "cache-control"), "no-store");
                assert_eq!(wert(&kopf, "content-length"), UNBEKANNT.len().to_string());
                sicherheitskoepfe(&kopf);
            }
        }

        #[tokio::test]
        async fn head_hat_die_koepfe_von_get_ohne_inhalt() {
            let (router, _, _) = router("server-head");
            for pfad in ["/app.js", "/", "/kunden/1", "/api/x", "/tower-ca.crt", "/favicon.ico"] {
                let (status, kopf, koerper) = holen(&router, Method::GET, pfad).await;
                let (status_kopf, kopf_kopf, leer) = holen(&router, Method::HEAD, pfad).await;
                assert_eq!(status_kopf, status, "{pfad}");
                assert!(leer.is_empty(), "{pfad}");
                assert_eq!(wert(&kopf_kopf, "content-length"), koerper.len().to_string(), "{pfad}");
                for name in ["content-type", "cache-control", "content-length"] {
                    assert_eq!(wert(&kopf_kopf, name), wert(&kopf, name), "{pfad} {name}");
                }
                sicherheitskoepfe(&kopf_kopf);
            }
        }

        #[tokio::test]
        async fn nicht_lesbare_datei_gibt_500_im_fehlerformat_mit_gegenprobe() {
            let (router, seite, zertifikate) = router("server-fehlt");
            fs::remove_file(seite.join("app.js")).expect("löschen");
            fs::remove_file(zertifikate.join("ca.crt")).expect("löschen");
            fs::remove_file(seite.join("index.html")).expect("löschen");
            for pfad in ["/app.js", "/tower-ca.crt", "/", "/irgendwo"] {
                let (status, kopf, koerper) = holen(&router, Method::GET, pfad).await;
                assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{pfad}");
                assert_eq!(String::from_utf8(koerper).expect("UTF-8"), NICHT_LESBAR, "{pfad}");
                assert_eq!(wert(&kopf, "cache-control"), "no-store");
                assert_eq!(wert(&kopf, "content-type"), "application/json; charset=utf-8");
                sicherheitskoepfe(&kopf);
            }
            let (status, _, _) = holen(&router, Method::GET, "/styles.css").await;
            assert_eq!(status, StatusCode::OK);
            fs::write(seite.join("app.js"), "neu").expect("schreiben");
            let (status, _, koerper) = holen(&router, Method::GET, "/app.js").await;
            assert_eq!((status, koerper), (StatusCode::OK, b"neu".to_vec()));
        }

        #[tokio::test]
        async fn absturz_gibt_500_im_fehlerformat_und_der_server_lebt_weiter() {
            let router = Bedienung::umhuellen(Router::new().route("/boese", get(|| async { panic!("Absicht im Test") })).route("/gut", get(|| async { "ok" })), Client::ohne());
            let (status, kopf, koerper) = holen(&router, Method::GET, "/boese").await;
            assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
            assert_eq!(String::from_utf8(koerper).expect("UTF-8"), NICHT_LESBAR);
            assert_eq!(wert(&kopf, "content-type"), "application/json; charset=utf-8");
            assert_eq!(wert(&kopf, "cache-control"), "no-store");
            sicherheitskoepfe(&kopf);
            let (status, kopf, koerper) = holen(&router, Method::GET, "/gut").await;
            assert_eq!((status, koerper), (StatusCode::OK, b"ok".to_vec()));
            sicherheitskoepfe(&kopf);
        }

        #[tokio::test]
        async fn andere_methoden_werden_nicht_ausgeliefert() {
            let (router, _, _) = router("server-methoden");
            let (status, kopf, koerper) = holen(&router, Method::POST, "/app.js").await;
            assert_eq!(status, StatusCode::NOT_IMPLEMENTED);
            assert!(String::from_utf8_lossy(&koerper).contains(r#""code": "not_implemented""#));
            assert_eq!(wert(&kopf, "cache-control"), "no-store");
            sicherheitskoepfe(&kopf);
            for methode in [Method::PUT, Method::DELETE, Method::PATCH, Method::OPTIONS, Method::TRACE] {
                let (status, kopf, koerper) = holen(&router, methode.clone(), "/app.js").await;
                assert_eq!(status, StatusCode::NOT_IMPLEMENTED, "{methode}");
                assert_eq!(wert(&kopf, "content-type"), "text/html;charset=utf-8", "{methode}");
                assert_eq!(wert(&kopf, "content-length"), koerper.len().to_string(), "{methode}");
                assert!(String::from_utf8_lossy(&koerper).contains(&format!("<p>Message: Unsupported method ('{methode}').</p>")), "{methode}");
                assert!(!String::from_utf8_lossy(&koerper).contains("not_implemented"), "{methode}");
                for name in ["cache-control", "content-security-policy", "strict-transport-security", "x-content-type-options", "x-frame-options"] {
                    assert!(kopf.get(name).is_none(), "{methode}: {name}");
                }
            }
        }

        const HEIMNETZ: &str = "192.168.178.50";
        const HERKUNFT: &str = "https://192.168.178.38";
        const PROJEKTE: &str = r#"{"projekte": {"beispiel": {"titel": "Beispiel", "github": "a/beispiel", "budget": 10}}, "chat_budget": 10.0}"#;
        const FEHLER_ADRESSE: &str = r#"{"error": {"code": "forbidden", "message": "Nur aus dem eigenen Netz erlaubt."}}"#;
        const FEHLER_HERKUNFT: &str = r#"{"error": {"code": "forbidden", "message": "Fremde Herkunft abgelehnt."}}"#;
        const FEHLER_TYP: &str = r#"{"error": {"code": "type", "message": "Nur JSON."}}"#;
        const FEHLER_GROESSE: &str = r#"{"error": {"code": "too_large", "message": "Die Anfrage ist zu groß."}}"#;
        const FEHLER_FORMAT: &str = r#"{"error": {"code": "format", "message": "Unlesbare Anfrage."}}"#;
        const OK: &str = r#"{"ok": true}"#;

        struct Postfach {
            router: Router,
            wurzel: PathBuf,
        }

        fn annahme(name: &str) -> Postfach {
            annahme_mit(name, |_| None)
        }

        fn annahme_mit(name: &str, dienste: impl FnOnce(&Path) -> Option<Dienste>) -> Postfach {
            annahme_fuer(name, dienste, Vec::new())
        }

        fn annahme_fuer(name: &str, dienste: impl FnOnce(&Path) -> Option<Dienste>, zusatz: Vec<(String, JsonWert)>) -> Postfach {
            let (seite, zertifikate) = aufbauen(name);
            let wurzel = seite.parent().expect("Wurzel").to_path_buf();
            for ordner in ["srv/auftrag/wunsch", "srv/auftrag/entscheidung", "srv/auftrag/schluessel", "srv/auftrag/vorschau", "srv/seite", "srv/pruef/strecke"] {
                fs::create_dir_all(wurzel.join(ordner)).expect("Ordner");
            }
            fs::write(wurzel.join("srv/seite/projekte.json"), PROJEKTE).expect("Projekte");
            let mut einstellungen = Einstellungen::standard();
            let text = |wert: &str| JsonWert::Text(wert.to_owned());
            einstellungen.mischen(vec![("adresse".into(), text("192.168.178.38")), ("netze".into(), JsonWert::Liste(vec![text("192.168.178.0/24"), text("10.8.0.0/24")]))]);
            einstellungen.mischen(zusatz);
            assert!(einstellungen.broken().is_empty(), "{:?}", einstellungen.broken());
            let buch = wurzel.join("srv/seite/tagebuch.jsonl");
            let tagebuch = Tagebuch { ziel: Some(buch.clone()), quellen: vec![buch] };
            let mut annahme = Annahme::mit(wurzel.clone(), tagebuch, || 1_000_000.0);
            if let Some(dienste) = dienste(&wurzel) {
                annahme = annahme.mit_diensten(dienste);
            }
            let seite = Seite::neu(seite, zertifikate).mit_client(Client::aus(&einstellungen)).mit_annahme(Herkunft::aus(einstellungen), annahme);
            Postfach { router: Bedienung::router(seite), wurzel }
        }

        impl Postfach {
            async fn roh(&self, pfad: &str, adresse: Option<&str>, kopf: &[(&str, &str)], inhalt: impl AsRef<[u8]>) -> (StatusCode, HeaderMap, String) {
                let mut anfrage = Request::builder().method(Method::POST).uri(pfad);
                for (name, wert) in kopf {
                    anfrage = anfrage.header(*name, *wert);
                }
                let mut anfrage = anfrage.body(Body::from(inhalt.as_ref().to_vec())).expect("Anfrage");
                if let Some(adresse) = adresse {
                    anfrage.extensions_mut().insert(ConnectInfo(SocketAddr::new(adresse.parse().expect("Adresse"), 50_000)));
                }
                let antwort = self.router.clone().oneshot(anfrage).await.expect("Antwort");
                let (kopf, koerper) = antwort.into_parts();
                (kopf.status, kopf.headers, String::from_utf8(koerper.collect().await.expect("Körper").to_bytes().to_vec()).expect("UTF-8"))
            }

            async fn von(&self, adresse: &str, pfad: &str, inhalt: impl AsRef<[u8]>) -> (StatusCode, String) {
                let laenge = inhalt.as_ref().len().to_string();
                let kopf = [("origin", HERKUNFT), ("content-type", "application/json"), ("content-length", laenge.as_str())];
                let (status, antwort_kopf, text) = self.roh(pfad, Some(adresse), &kopf, inhalt).await;
                sicherheitskoepfe(&antwort_kopf);
                assert_eq!(wert(&antwort_kopf, "content-type"), "application/json; charset=utf-8");
                assert_eq!(wert(&antwort_kopf, "cache-control"), "no-store");
                (status, text)
            }

            async fn senden(&self, pfad: &str, inhalt: impl AsRef<[u8]>) -> (StatusCode, String) {
                self.von(HEIMNETZ, pfad, inhalt).await
            }

            fn ordner(&self, ordner: &str) -> PathBuf {
                self.wurzel.join(ordner)
            }

            fn datei(&self, datei: &str, inhalt: &str) {
                fs::write(self.wurzel.join(datei), inhalt).expect("Datei");
            }

            fn briefe(&self, ordner: &str) -> Vec<String> {
                let mut namen: Vec<PathBuf> = fs::read_dir(self.ordner(ordner)).expect("Ordner").map(|eintrag| eintrag.expect("Eintrag").path()).collect();
                namen.sort();
                let mut inhalte: Vec<String> = namen.iter().map(|pfad| fs::read_to_string(pfad).expect("Brief")).collect();
                inhalte.sort();
                inhalte
            }

            fn tagebuch(&self) -> Vec<String> {
                fs::read_to_string(self.ordner("srv/seite/tagebuch.jsonl")).map(|text| text.lines().map(str::to_owned).collect()).unwrap_or_default()
            }
        }

        fn fehler(code: &str, text: &str) -> String {
            format!(r#"{{"error": {{"code": "{code}", "message": "{text}"}}}}"#)
        }

        #[tokio::test]
        async fn post_ohne_heimnetz_adresse_gibt_403_und_nichts_wird_geschrieben() {
            let post = annahme("post-adresse");
            let inhalt = r#"{"projekt": "beispiel", "text": "Baue den Kern der Seite"}"#;
            let kopf = [("origin", HERKUNFT), ("content-type", "application/json"), ("content-length", "52")];
            for adresse in [Some("127.0.0.1"), Some("::1"), Some("192.168.178.38"), Some("8.8.8.8"), Some("192.168.179.5"), Some("2001:db8::1"), None] {
                let (status, _, text) = post.roh("/api/auftrag", adresse, &kopf, inhalt).await;
                assert_eq!((status, text.as_str()), (StatusCode::FORBIDDEN, FEHLER_ADRESSE), "{adresse:?}");
            }
            let (status, _, _) = post.roh("/api/gibtsnicht", Some("8.8.8.8"), &[], "").await;
            assert_eq!(status, StatusCode::FORBIDDEN);
            assert!(post.briefe("srv/auftrag/wunsch").is_empty() && post.tagebuch().is_empty());
            for adresse in [HEIMNETZ, "10.8.0.7", "192.168.178.1"] {
                assert_eq!(post.von(adresse, "/api/auftrag", inhalt).await.0, StatusCode::OK, "{adresse}");
            }
        }

        fn gegenstelle(adresse: &str) -> ConnectInfo<SocketAddr> {
            ConnectInfo(SocketAddr::new(adresse.parse().expect("Adresse"), 50_000))
        }

        fn weitergeleitet(zeilen: &[&str]) -> HeaderMap {
            let mut kopf = HeaderMap::new();
            for zeile in zeilen {
                kopf.append("x-forwarded-for", HeaderValue::from_str(zeile).expect("Kopf"));
            }
            kopf
        }

        #[test]
        fn client_wertet_den_weiterleitungskopf_nur_vom_vertrauten_proxy_aus() {
            const UEBERNOMMEN: &str = "Weiterleitungskopf des vertrauten Proxys übernommen";
            const UNBRAUCHBAR: &str = "Weiterleitungskopf des vertrauten Proxys unbrauchbar, Gegenstelle gilt";
            const IGNORIERT: &str = "Weiterleitungskopf ignoriert, die Gegenstelle ist nicht der vertraute Proxy";
            const OHNE_KOPF: &str = "Gegenstelle gilt, kein Weiterleitungskopf";
            let proxy = Client::mit(Some("10.8.0.1".parse().expect("Adresse")));
            let ohne = Client::ohne();
            let faelle: &[(&Client, &str, &[&str], &str, &str)] = &[
                (&proxy, "10.8.0.1", &["192.168.178.50"], "192.168.178.50", UEBERNOMMEN),
                (&proxy, "10.8.0.1", &["6.6.6.6, 192.168.178.50"], "192.168.178.50", UEBERNOMMEN),
                (&proxy, "10.8.0.1", &["6.6.6.6", "192.168.178.50"], "192.168.178.50", UEBERNOMMEN),
                (&proxy, "10.8.0.1", &["2001:db8:0:0:0:0:0:1"], "2001:db8::1", UEBERNOMMEN),
                (&proxy, "::ffff:10.8.0.1", &["192.168.178.50"], "192.168.178.50", UEBERNOMMEN),
                (&proxy, "10.8.0.1", &["::ffff:192.168.178.50"], "192.168.178.50", UEBERNOMMEN),
                (&proxy, "10.8.0.1", &[], "10.8.0.1", OHNE_KOPF),
                (&proxy, "10.8.0.1", &["keine Adresse"], "10.8.0.1", UNBRAUCHBAR),
                (&proxy, "10.8.0.1", &["192.168.178.50,"], "10.8.0.1", UNBRAUCHBAR),
                (&proxy, "10.8.0.1", &["192.168.178.50:80"], "10.8.0.1", UNBRAUCHBAR),
                (&proxy, "8.8.8.8", &["192.168.178.50"], "8.8.8.8", IGNORIERT),
                (&proxy, "10.8.0.2", &["192.168.178.50"], "10.8.0.2", IGNORIERT),
                (&ohne, "10.8.0.1", &["192.168.178.50"], "10.8.0.1", IGNORIERT),
                (&ohne, "10.8.0.1", &[], "10.8.0.1", OHNE_KOPF),
            ];
            for &(client, von, zeilen, soll, grund) in faelle {
                let kopf = weitergeleitet(zeilen);
                let (ip, text) = crate::fundament::tests::fundament::mitschreiben(|| client.ip(&kopf, Some(&gegenstelle(von))));
                assert_eq!(ip, soll, "{von} {zeilen:?}");
                assert_eq!(text.lines().count(), 1, "{text}");
                for teil in ["quelle=Client", "was=adresse", grund, &format!("ergebnis={soll}")] {
                    assert!(text.contains(teil), "{teil} fehlt in {text}");
                }
            }
            let (ip, text) = crate::fundament::tests::fundament::mitschreiben(|| proxy.ip(&weitergeleitet(&["192.168.178.50"]), None));
            assert_eq!(ip, "unbekannt");
            assert!(text.contains("keine Gegenstelle bekannt"), "{text}");
        }

        #[test]
        fn client_hat_seine_regel_je_einmal_gebrochen_und_erfuellt() {
            assert!(Client::ohne().broken().is_empty());
            assert!(Client::mit(Some("10.8.0.1".parse().expect("Adresse"))).broken().is_empty());
            for unbestimmt in ["0.0.0.0", "::", "224.0.0.1", "ff02::1"] {
                assert_eq!(Client::mit(Some(unbestimmt.parse().expect("Adresse"))).broken(), vec!["Der vertraute Proxy ist eine bestimmte Adresse"], "{unbestimmt}");
            }
            let mut einstellungen = Einstellungen::standard();
            einstellungen.mischen(vec![("proxy".into(), JsonWert::Text("::ffff:10.8.0.1".into()))]);
            assert_eq!(Client::aus(&einstellungen).proxy, Some("10.8.0.1".parse().expect("Adresse")));
            assert_eq!(Client::aus(&Einstellungen::standard()).proxy, None);
        }

        #[test]
        fn herkunft_kennt_die_oeffentliche_adresse_und_protokolliert_jede_entscheidung() {
            let mut einstellungen = Einstellungen::standard();
            einstellungen.mischen(vec![("oeffentlich".into(), JsonWert::Text("https://Werft.Example/".into()))]);
            let mit = Herkunft::aus(einstellungen);
            assert!(mit.broken().is_empty());
            assert_eq!(mit.oeffentlich.as_deref(), Some("https://werft.example"));
            let ohne = Herkunft::aus(Einstellungen::standard());
            assert_eq!(ohne.oeffentlich, None);
            let kaputt = Herkunft { oeffentlich: Some("http://werft.example/pfad".into()), ..Herkunft::aus(Einstellungen::standard()) };
            assert_eq!(kaputt.broken(), vec!["Die öffentliche Herkunft ist eine https-Adresse ohne Pfad"]);
            let kopf = |origin: &str| {
                let mut kopf = weitergeleitet(&[]);
                kopf.insert(header::ORIGIN, HeaderValue::from_str(origin).expect("Kopf"));
                kopf.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/json"));
                kopf
            };
            for (herkunft, origin, erlaubt, grund) in [
                (&mit, "https://werft.example", true, "erlaubt: öffentliche Adresse"),
                (&mit, "https://127.0.0.1", true, "erlaubt: eigene Adresse"),
                (&mit, "https://werft.example:8443", false, "abgelehnt: fremde Herkunft"),
                (&mit, "http://werft.example", false, "abgelehnt: fremde Herkunft"),
                (&mit, "https://boese.example", false, "abgelehnt: fremde Herkunft"),
                (&ohne, "https://werft.example", false, "abgelehnt: fremde Herkunft"),
                (&ohne, "https://127.0.0.1", true, "erlaubt: eigene Adresse"),
            ] {
                let (antwort, text) = crate::fundament::tests::fundament::mitschreiben(|| herkunft.pruefen("127.0.0.2", &kopf(origin)));
                assert_eq!(antwort.is_none(), erlaubt, "{origin}");
                assert_eq!(text.lines().count(), 1, "{text}");
                for teil in ["quelle=Herkunft", "was=herkunft", grund, &format!("origin={origin}")] {
                    assert!(text.contains(teil), "{teil} fehlt in {text}");
                }
            }
        }

        #[tokio::test]
        async fn hinter_dem_proxy_zaehlt_die_adresse_des_kunden_und_die_oeffentliche_herkunft() {
            let zusatz = vec![("oeffentlich".to_owned(), JsonWert::Text("https://werft.example".into())), ("proxy".to_owned(), JsonWert::Text("10.8.0.1".into()))];
            let post = annahme_fuer("post-proxy", |_| None, zusatz);
            let inhalt = r#"{"projekt": "beispiel", "text": "Baue den Kern der Seite"}"#;
            let laenge = inhalt.len().to_string();
            let kopf = |origin: &'static str, kunde: Option<&'static str>| {
                let mut kopf = vec![("origin", origin), ("content-type", "application/json"), ("content-length", laenge.as_str()), ("sec-fetch-site", "same-origin")];
                kopf.extend(kunde.map(|kunde| ("x-forwarded-for", kunde)));
                kopf
            };
            let (status, _, _) = post.roh("/api/auftrag", Some("10.8.0.1"), &kopf("https://werft.example", Some("192.168.178.50")), inhalt).await;
            assert_eq!(status, StatusCode::OK, "Kunde im Heimnetz hinter dem Proxy");
            let (status, _, text) = post.roh("/api/auftrag", Some("10.8.0.1"), &kopf("https://werft.example", Some("8.8.8.8")), inhalt).await;
            assert_eq!((status, text.as_str()), (StatusCode::FORBIDDEN, FEHLER_ADRESSE), "Kunde außerhalb der Netze hinter dem Proxy");
            let (status, _, _) = post.roh("/api/auftrag", Some("10.8.0.1"), &kopf("https://werft.example", None), inhalt).await;
            assert_eq!(status, StatusCode::OK, "ohne Kopf gilt der Proxy selbst, der im Netz 10.8.0.0/24 liegt");
            let (status, _, text) = post.roh("/api/auftrag", Some("8.8.8.8"), &kopf("https://werft.example", Some("192.168.178.50")), inhalt).await;
            assert_eq!((status, text.as_str()), (StatusCode::FORBIDDEN, FEHLER_ADRESSE), "Gegenprobe: ein Fremder kann den Kopf nicht fälschen");
            let (status, _, text) = post.roh("/api/auftrag", Some("10.8.0.1"), &kopf("https://boese.example", Some("192.168.178.50")), inhalt).await;
            assert_eq!((status, text.as_str()), (StatusCode::FORBIDDEN, FEHLER_HERKUNFT), "fremde Herkunft hinter dem Proxy");
            let ohne_proxy = annahme("post-ohne-proxy");
            let (status, _, text) = ohne_proxy.roh("/api/auftrag", Some("10.8.0.1"), &kopf("https://werft.example", Some("192.168.178.50")), inhalt).await;
            assert_eq!((status, text.as_str()), (StatusCode::FORBIDDEN, FEHLER_HERKUNFT), "Gegenprobe: ohne Einstellung ist die öffentliche Adresse fremd");
            let (status, _, _) = ohne_proxy.roh("/api/auftrag", Some("10.8.0.1"), &kopf(HERKUNFT, Some("8.8.8.8")), inhalt).await;
            assert_eq!(status, StatusCode::OK, "Gegenprobe: ohne vertrauten Proxy gilt die Gegenstelle und der Kopf wird ignoriert");
        }

        #[tokio::test]
        async fn post_mit_fremder_herkunft_gibt_403() {
            let post = annahme("post-herkunft");
            let inhalt = r#"{"projekt": "beispiel"}"#;
            let laenge = inhalt.len().to_string();
            let gut = [("origin", HERKUNFT), ("content-type", "application/json"), ("content-length", laenge.as_str())];
            let ohne_origin = [("content-type", "application/json"), ("content-length", laenge.as_str())];
            let fremd = [("origin", "https://böse.example"), ("content-type", "application/json"), ("content-length", laenge.as_str())];
            let mit_port = [("origin", "https://192.168.178.38:443"), ("content-type", "application/json"), ("content-length", laenge.as_str())];
            let nur_http = [("origin", "http://192.168.178.38"), ("content-type", "application/json"), ("content-length", laenge.as_str())];
            for kopf in [&ohne_origin[..], &fremd[..], &mit_port[..], &nur_http[..]] {
                let (status, _, text) = post.roh("/api/moment", Some(HEIMNETZ), kopf, inhalt).await;
                assert_eq!((status, text.as_str()), (StatusCode::FORBIDDEN, FEHLER_HERKUNFT), "{kopf:?}");
            }
            for seite in ["cross-site", "same-site", "none", ""] {
                let mut kopf = gut.to_vec();
                kopf.push(("sec-fetch-site", seite));
                let (status, _, text) = post.roh("/api/moment", Some(HEIMNETZ), &kopf, inhalt).await;
                assert_eq!((status, text.as_str()), (StatusCode::FORBIDDEN, FEHLER_HERKUNFT), "{seite}");
            }
            assert!(post.briefe("srv/auftrag/wunsch").is_empty());
            let mut kopf = gut.to_vec();
            kopf.push(("sec-fetch-site", "same-origin"));
            assert_eq!(post.roh("/api/moment", Some(HEIMNETZ), &kopf, inhalt).await.0, StatusCode::OK);
            assert_eq!(post.roh("/api/moment", Some(HEIMNETZ), &gut, inhalt).await.0, StatusCode::OK);
            let (status, _, text) = post.roh("/api/gibtsnicht", Some(HEIMNETZ), &fremd, inhalt).await;
            assert_eq!((status, text.as_str()), (StatusCode::FORBIDDEN, FEHLER_HERKUNFT));
        }

        #[tokio::test]
        async fn post_ohne_json_gibt_415() {
            let post = annahme("post-typ");
            let inhalt = r#"{"projekt": "beispiel"}"#;
            let laenge = inhalt.len().to_string();
            for typ in [None, Some("text/plain"), Some("application/x-www-form-urlencoded"), Some("Application/JSON"), Some("text/json")] {
                let mut kopf = vec![("origin", HERKUNFT), ("content-length", laenge.as_str())];
                kopf.extend(typ.map(|typ| ("content-type", typ)));
                let (status, _, text) = post.roh("/api/moment", Some(HEIMNETZ), &kopf, inhalt).await;
                assert_eq!((status, text.as_str()), (StatusCode::UNSUPPORTED_MEDIA_TYPE, FEHLER_TYP), "{typ:?}");
            }
            for typ in ["application/json", "application/json; charset=utf-8", "application/jsonx"] {
                let kopf = [("origin", HERKUNFT), ("content-type", typ), ("content-length", laenge.as_str())];
                assert_eq!(post.roh("/api/moment", Some(HEIMNETZ), &kopf, inhalt).await.0, StatusCode::OK, "{typ}");
            }
            assert_eq!(post.briefe("srv/auftrag/wunsch").len(), 3);
        }

        #[tokio::test]
        async fn post_ausserhalb_von_1_bis_131072_bytes_gibt_413() {
            let post = annahme("post-groesse");
            let kopf = |laenge: Option<&'static str>| {
                let mut kopf = vec![("origin", HERKUNFT), ("content-type", "application/json")];
                kopf.extend(laenge.map(|laenge| ("content-length", laenge)));
                kopf
            };
            for laenge in [None, Some("0"), Some("131073"), Some("-1"), Some("abc"), Some("99999999999999999999999"), Some("")] {
                let (status, _, text) = post.roh("/api/moment", Some(HEIMNETZ), &kopf(laenge), r#"{"projekt": "beispiel"}"#).await;
                assert_eq!((status, text.as_str()), (StatusCode::PAYLOAD_TOO_LARGE, FEHLER_GROESSE), "{laenge:?}");
            }
            let fuellung = "x".repeat(131_072 - r#"{"projekt": "beispiel", "text": ""}"#.len());
            let voll = format!(r#"{{"projekt": "beispiel", "text": "{fuellung}"}}"#);
            assert_eq!(voll.len(), 131_072);
            let (status, text) = post.senden("/api/auftrag", &voll).await;
            assert_eq!((status, text), (StatusCode::UNPROCESSABLE_ENTITY, fehler("invalid", "Beschreibe den Auftrag in 10 bis 2000 Zeichen.")));
            let zu_viel = format!("{voll} ");
            let laenge = zu_viel.len().to_string();
            let (status, _, text) = post.roh("/api/auftrag", Some(HEIMNETZ), &[("origin", HERKUNFT), ("content-type", "application/json"), ("content-length", laenge.as_str())], &zu_viel).await;
            assert_eq!((status, text.as_str()), (StatusCode::PAYLOAD_TOO_LARGE, FEHLER_GROESSE));
            assert_eq!(post.senden("/api/moment", "{\"projekt\": \"beispiel\"}").await, (StatusCode::OK, OK.to_owned()));
        }

        #[tokio::test]
        async fn post_mit_unlesbarem_inhalt_oder_ohne_objekt_gibt_400() {
            let post = annahme("post-format");
            for inhalt in ["{", "nicht json", "[]", "null", "5", "\"text\"", "[{\"projekt\": \"beispiel\"}]", "true", "{\"a\": 1,}", "{'a': 1}"] {
                assert_eq!(post.senden("/api/moment", inhalt).await, (StatusCode::BAD_REQUEST, FEHLER_FORMAT.to_owned()), "{inhalt}");
            }
            assert!(post.briefe("srv/auftrag/wunsch").is_empty());
            assert_eq!(post.senden("/api/moment", "{}").await, (StatusCode::UNPROCESSABLE_ENTITY, fehler("invalid", "Dieses Projekt gibt es nicht.")));
            assert_eq!(post.senden("/api/moment", "{\"projekt\": \"beispiel\", \"projekt\": \"fremd\"}").await.0, StatusCode::UNPROCESSABLE_ENTITY, "letzter Wert gewinnt wie in Python");
        }

        #[tokio::test]
        async fn post_liest_die_kodierungen_wie_json_loads_von_python() {
            let post = annahme("post-kodierung");
            let text = r#"{"projekt": "beispiel", "text": "Ölmühle"}"#;
            let utf16 = |gross: bool, mit_bom: bool| {
                let mut bytes: Vec<u8> = match (mit_bom, gross) {
                    (false, _) => Vec::new(),
                    (true, true) => vec![0xfe, 0xff],
                    (true, false) => vec![0xff, 0xfe],
                };
                for einheit in text.encode_utf16() {
                    bytes.extend(if gross { einheit.to_be_bytes() } else { einheit.to_le_bytes() });
                }
                bytes
            };
            let utf32 = |gross: bool, mit_bom: bool| {
                let mut bytes: Vec<u8> = match (mit_bom, gross) {
                    (false, _) => Vec::new(),
                    (true, true) => vec![0, 0, 0xfe, 0xff],
                    (true, false) => vec![0xff, 0xfe, 0, 0],
                };
                for zeichen in text.chars() {
                    bytes.extend(if gross { u32::from(zeichen).to_be_bytes() } else { u32::from(zeichen).to_le_bytes() });
                }
                bytes
            };
            let mut mit_bom = vec![0xef, 0xbb, 0xbf];
            mit_bom.extend(text.as_bytes());
            let angenommen = [
                ("UTF-8 mit Byte-Order-Mark", mit_bom.clone()),
                ("UTF-16 mit Byte-Order-Mark, klein", utf16(false, true)),
                ("UTF-16 mit Byte-Order-Mark, groß", utf16(true, true)),
                ("UTF-16 ohne Byte-Order-Mark, klein", utf16(false, false)),
                ("UTF-16 ohne Byte-Order-Mark, groß", utf16(true, false)),
                ("UTF-32 mit Byte-Order-Mark, klein", utf32(false, true)),
                ("UTF-32 mit Byte-Order-Mark, groß", utf32(true, true)),
                ("UTF-32 ohne Byte-Order-Mark, klein", utf32(false, false)),
                ("UTF-32 ohne Byte-Order-Mark, groß", utf32(true, false)),
            ];
            for (name, bytes) in &angenommen {
                assert_eq!(post.senden("/api/moment", bytes).await, (StatusCode::OK, OK.to_owned()), "{name}");
            }
            assert_eq!(post.briefe("srv/auftrag/wunsch").len(), angenommen.len());
            let mut zwei_boms = vec![0xef, 0xbb, 0xbf];
            zwei_boms.extend(&mit_bom);
            let mut ungerade = utf16(false, true);
            ungerade.pop();
            let abgelehnt = [
                ("zwei Byte-Order-Marks", zwei_boms),
                ("Byte-Order-Mark allein", vec![0xef, 0xbb, 0xbf]),
                ("UTF-16 endet mitten im Zeichen", ungerade),
                ("UTF-16 mit einzelnem Ersatzzeichen", vec![0xff, 0xfe, 0x00, 0xd8, 0x7b, 0x00, 0x7d, 0x00]),
                ("UTF-32 mit ungültigem Zeichen", vec![0xff, 0xfe, 0, 0, 0x00, 0xd8, 0, 0]),
                ("UTF-8 mit Ersatzzeichen", vec![b'{', b'"', 0xed, 0xa0, 0x80, b'"', b':', b'1', b'}']),
                ("kein UTF-8", vec![b'{', b'"', 0xff, b'"', b':', b'1', b'}']),
            ];
            for (name, bytes) in abgelehnt {
                assert_eq!(post.senden("/api/moment", &bytes).await, (StatusCode::BAD_REQUEST, FEHLER_FORMAT.to_owned()), "{name}");
            }
            assert_eq!(post.briefe("srv/auftrag/wunsch").len(), angenommen.len());
        }

        #[tokio::test]
        async fn post_auf_unbekannten_und_noch_nicht_angeschlossenen_pfaden() {
            let post = annahme("post-pfade");
            for pfad in ["/api/gibtsnicht", "/", "/app.js", "/api/auftrag/", "/api/Auftrag", "/api/status", "/api/live", "//api/gibtsnicht"] {
                assert_eq!(post.senden(pfad, "{}").await, (StatusCode::NOT_FOUND, fehler("not_found", "Unbekannte Anfrage.")), "{pfad}");
            }
            for pfad in ["//api/auftrag", "///api/auftrag", "//api/auftrag?x=1"] {
                assert_eq!(post.senden(pfad, "{}").await, post.senden("/api/auftrag", "{}").await, "{pfad}: führende Schrägstriche zählen wie in Python als einer");
            }
            assert_ne!(post.senden("/api/auftrag", "{}").await.0, StatusCode::NOT_FOUND, "Gegenprobe: die Route selbst ist da");
            assert_eq!(post.senden("/api//auftrag", "{}").await.0, StatusCode::NOT_FOUND, "Schrägstriche in der Mitte bleiben");
            for pfad in ["/api/chat", "/api/regeln/helfer", "/api/projekt/pruefen"] {
                let (status, text) = post.senden(pfad, r#"{"projekt": "beispiel", "text": "Hallo"}"#).await;
                assert_eq!(status, StatusCode::NOT_IMPLEMENTED, "{pfad}: ohne Dienste nicht angeschlossen");
                assert!(text.contains(r#""code": "not_implemented""#), "{pfad}");
            }
            assert_eq!(post.senden("/api/moment?x=1", "{}").await.0, StatusCode::UNPROCESSABLE_ENTITY, "Anfrageteil wird abgetrennt");
        }

        #[tokio::test]
        async fn auftrag_geben_wirft_den_brief_und_schreibt_das_tagebuch() {
            let post = annahme("auftrag-geben");
            let text = "Baue den Kern der Seite mit Ümläuten";
            assert_eq!(post.senden("/api/auftrag", &format!(r#"{{"projekt": "beispiel", "text": "  {text}  "}}"#)).await, (StatusCode::OK, OK.to_owned()));
            assert_eq!(post.briefe("srv/auftrag/wunsch"), vec![format!(r#"{{"art": "bauen", "projekt": "beispiel", "text": "{text}"}}"#)]);
            let buch = post.tagebuch();
            assert_eq!(buch.len(), 1);
            assert!(buch[0].contains(r#""art": "entscheidung""#) && buch[0].contains(r#""projekt": "beispiel""#) && buch[0].contains(&format!("du hast beauftragt: {text}")), "{}", buch[0]);
            let lang = "ä".repeat(200);
            post.senden("/api/auftrag", &format!(r#"{{"projekt": "beispiel", "text": "{lang}"}}"#)).await;
            assert!(post.tagebuch()[1].contains(&format!("du hast beauftragt: {}\"", "ä".repeat(160))));
        }

        #[tokio::test]
        async fn auftrag_geben_lehnt_jede_regel_einzeln_ab_mit_gegenprobe() {
            let post = annahme("auftrag-regeln");
            let kein_projekt = fehler("invalid", "Dieses Projekt gibt es nicht.");
            let kurz = fehler("invalid", "Beschreibe den Auftrag in 10 bis 2000 Zeichen.");
            for inhalt in [
                r#"{"text": "Baue den Kern der Seite"}"#,
                r#"{"projekt": "fremd", "text": "Baue den Kern der Seite"}"#,
                r#"{"projekt": "../x", "text": "Baue den Kern der Seite"}"#,
                r#"{"projekt": 5, "text": "Baue den Kern der Seite"}"#,
                r#"{"projekt": ["beispiel"], "text": "Baue den Kern der Seite"}"#,
            ] {
                assert_eq!(post.senden("/api/auftrag", inhalt).await, (StatusCode::UNPROCESSABLE_ENTITY, kein_projekt.clone()), "{inhalt}");
            }
            let lang = "x".repeat(2001);
            for text in ["", "         ", "kurz", "123456789", &lang] {
                let (status, antwort) = post.senden("/api/auftrag", &format!(r#"{{"projekt": "beispiel", "text": "{text}"}}"#)).await;
                assert_eq!((status, antwort), (StatusCode::UNPROCESSABLE_ENTITY, kurz.clone()), "{text}");
            }
            assert_eq!(post.senden("/api/auftrag", r#"{"projekt": "beispiel"}"#).await, (StatusCode::UNPROCESSABLE_ENTITY, kurz.clone()));
            assert_eq!(post.senden("/api/auftrag", r#"{"projekt": "beispiel", "text": 1234567890}"#).await.0, StatusCode::OK, "Zahl wird zum Text wie in Python");
            let genau = "x".repeat(2000);
            let (status, _) = post.senden("/api/auftrag", &format!(r#"{{"projekt": "beispiel", "text": "{genau}"}}"#)).await;
            assert_eq!(status, StatusCode::OK);
            let zehn = "x".repeat(10);
            let (status, _) = post.senden("/api/auftrag", &format!(r#"{{"projekt": "beispiel", "text": "{zehn}"}}"#)).await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(post.briefe("srv/auftrag/wunsch").len(), 3);
            assert_eq!(post.tagebuch().len(), 3);
        }

        #[tokio::test]
        async fn auftrag_geben_wartet_bei_laufendem_auftrag_und_haengender_einschaetzung() {
            let post = annahme("auftrag-belegt");
            let inhalt = r#"{"projekt": "beispiel", "text": "Baue den Kern der Seite"}"#;
            let belegt = fehler("busy", "Es läuft schon ein Auftrag. Der nächste geht, wenn er fertig ist.");
            for status in ["neu", "baut", "veröffentlicht gerade", "pausiert"] {
                post.datei("srv/pruef/strecke/zustand.json", &format!(r#"{{"beispiel": {{"auftrag": {{"status": "{status}"}}}}}}"#));
                assert_eq!(post.senden("/api/auftrag", inhalt).await, (StatusCode::CONFLICT, belegt.clone()), "{status}");
            }
            let schaetzt = fehler("busy", "Die Einschätzung läuft noch. Gleich ist sie fertig.");
            post.datei("srv/pruef/strecke/zustand.json", r#"{"beispiel": {"auftrag": {"status": "prüft", "zeit": 999000.0}}}"#);
            assert_eq!(post.senden("/api/auftrag", inhalt).await, (StatusCode::CONFLICT, schaetzt.clone()));
            post.datei("srv/pruef/strecke/zustand.json", r#"{"beispiel": {"auftrag": {"status": "prüft"}}}"#);
            assert_eq!(post.senden("/api/auftrag", inhalt).await, (StatusCode::OK, OK.to_owned()), "ohne Zeit gilt sie als hängend");
            post.datei("srv/pruef/strecke/zustand.json", r#"{"beispiel": {"auftrag": {"status": "prüft", "zeit": 996999.0}}}"#);
            assert_eq!(post.senden("/api/auftrag", inhalt).await, (StatusCode::OK, OK.to_owned()), "nach 3000 Sekunden hängt sie");
            post.datei("srv/pruef/strecke/zustand.json", r#"{"beispiel": {"auftrag": {"status": "fertig"}}}"#);
            assert_eq!(post.senden("/api/auftrag", inhalt).await.0, StatusCode::OK);
            post.datei("srv/pruef/strecke/zustand.json", r#"{"beispiel": {"auftrag": {"status": "eingeschätzt"}}}"#);
            assert_eq!(post.senden("/api/auftrag", inhalt).await.0, StatusCode::OK);
            assert_eq!(post.briefe("srv/auftrag/wunsch").len(), 4);
        }

        #[tokio::test]
        async fn auftrag_bauen_und_verwerfen_brauchen_einen_eingeschaetzten_auftrag() {
            let post = annahme("auftrag-entscheiden");
            let nichts = (StatusCode::CONFLICT, fehler("busy", "Es wartet kein eingeschätzter Auftrag."));
            let unbekannt = (StatusCode::UNPROCESSABLE_ENTITY, fehler("invalid", "Diese Anfrage gibt es nicht."));
            assert_eq!(post.senden("/api/auftrag/bauen", r#"{"projekt": "beispiel", "art": "auftrag-bauen"}"#).await, nichts);
            post.datei("srv/pruef/strecke/zustand.json", r#"{"beispiel": {"auftrag": {"status": "eingeschätzt"}}}"#);
            for inhalt in [r#"{"projekt": "beispiel", "art": "bauen"}"#, r#"{"projekt": "beispiel"}"#, r#"{"projekt": "fremd", "art": "auftrag-bauen"}"#, r#"{"art": "auftrag-bauen"}"#] {
                assert_eq!(post.senden("/api/auftrag/bauen", inhalt).await, unbekannt, "{inhalt}");
            }
            assert!(post.briefe("srv/auftrag/wunsch").is_empty());
            assert_eq!(post.senden("/api/auftrag/bauen", r#"{"projekt": "beispiel", "art": "auftrag-bauen", "regeln": true}"#).await, (StatusCode::OK, OK.to_owned()));
            assert_eq!(post.senden("/api/auftrag/bauen", r#"{"projekt": "beispiel", "art": "auftrag-bauen"}"#).await.0, StatusCode::OK);
            assert_eq!(post.senden("/api/auftrag/verwerfen", r#"{"projekt": "beispiel", "art": "auftrag-verwerfen", "regeln": 0}"#).await.0, StatusCode::OK);
            assert_eq!(
                post.briefe("srv/auftrag/wunsch"),
                vec![
                    r#"{"art": "auftrag-bauen", "projekt": "beispiel", "regeln": false}"#,
                    r#"{"art": "auftrag-bauen", "projekt": "beispiel", "regeln": true}"#,
                    r#"{"art": "auftrag-verwerfen", "projekt": "beispiel", "regeln": false}"#,
                ]
            );
            let buch = post.tagebuch().join("\n");
            for text in ["du gibst den Auftrag zum Bauen frei und passt die Regel an", "du gibst den Auftrag zum Bauen frei\"", "du verwirfst den Auftrag nach der Einschätzung"] {
                assert!(buch.contains(text), "{text}");
            }
        }

        #[tokio::test]
        async fn einfache_wuensche_werfen_denselben_brief_wie_python() {
            let post = annahme("einfache-wuensche");
            for (pfad, inhalt, brief, text) in [
                ("/api/auftrag/abbrechen", r#"{"projekt": "beispiel"}"#, r#"{"art": "abbrechen", "projekt": "beispiel"}"#, "du hast den Auftrag abgebrochen"),
                ("/api/moment", r#"{"projekt": "beispiel"}"#, r#"{"art": "moment", "projekt": "beispiel"}"#, "du lässt das ganze Projekt neu lesen"),
                ("/api/roadmap", r#"{"projekt": "beispiel", "art": "roadmap"}"#, r#"{"art": "roadmap", "projekt": "beispiel"}"#, "du lässt die Roadmap neu einschätzen"),
                ("/api/chronik", r#"{"projekt": "beispiel", "art": "chronik"}"#, r#"{"art": "chronik", "projekt": "beispiel"}"#, "du legst den CHANGELOG auf GitHub an"),
                ("/api/aktion", r#"{"projekt": "beispiel", "art": "pruefen"}"#, r#"{"art": "pruefen", "projekt": "beispiel"}"#, "du hast angestoßen: Prüfung jetzt starten"),
                ("/api/aktion", r#"{"projekt": "beispiel", "art": "reparieren"}"#, r#"{"art": "reparieren", "projekt": "beispiel"}"#, "du hast angestoßen: KI jetzt reparieren lassen"),
            ] {
                let vorher = post.briefe("srv/auftrag/wunsch").len();
                assert_eq!(post.senden(pfad, inhalt).await, (StatusCode::OK, OK.to_owned()), "{pfad}");
                let briefe = post.briefe("srv/auftrag/wunsch");
                assert_eq!((briefe.len(), briefe.iter().filter(|eintrag| eintrag.as_str() == brief).count()), (vorher + 1, 1), "{pfad}: {briefe:?}");
                assert!(post.tagebuch().last().expect("Zeile").contains(text), "{pfad}");
            }
            let wunsch = post.briefe("srv/auftrag/wunsch").len();
            let buch = post.tagebuch().len();
            for (pfad, inhalt, soll) in [
                ("/api/auftrag/abbrechen", r#"{"projekt": "fremd"}"#, "Dieses Projekt gibt es nicht."),
                ("/api/moment", r#"{}"#, "Dieses Projekt gibt es nicht."),
                ("/api/roadmap", r#"{"projekt": "beispiel", "art": "chronik2"}"#, "Diese Anfrage gibt es nicht."),
                ("/api/roadmap", r#"{"projekt": "beispiel", "art": "regeln"}"#, "Diese Anfrage gibt es nicht."),
                ("/api/chronik", r#"{"projekt": "fremd", "art": "chronik"}"#, "Diese Anfrage gibt es nicht."),
                ("/api/aktion", r#"{"projekt": "beispiel", "art": "loeschen"}"#, "Diese Aktion gibt es nicht."),
                ("/api/aktion", r#"{"projekt": "fremd", "art": "pruefen"}"#, "Diese Aktion gibt es nicht."),
                ("/api/aktion", r#"{"projekt": "beispiel"}"#, "Diese Aktion gibt es nicht."),
            ] {
                assert_eq!(post.senden(pfad, inhalt).await, (StatusCode::UNPROCESSABLE_ENTITY, fehler("invalid", soll)), "{pfad} {inhalt}");
            }
            assert_eq!((post.briefe("srv/auftrag/wunsch").len(), post.tagebuch().len()), (wunsch, buch));
        }

        #[tokio::test]
        async fn regeln_befehle_werfen_briefe_mit_text_und_hinweis() {
            let post = annahme("regeln-befehle");
            let datei = "# Regeln\\n\\n- Immer prüfen und sauber arbeiten\\n";
            for (pfad, art, tagebuch) in [
                ("/api/regeln", "regeln", "du lässt die CLAUDE.md von Sonnet prüfen und ins Tower-System einsortieren"),
                ("/api/regeln/uebernehmen", "regeln-uebernehmen", "du übernimmst die neue CLAUDE.md"),
                ("/api/regeln/verwerfen", "regeln-verwerfen", "du verwirfst den Vorschlag für die CLAUDE.md"),
                ("/api/regeln/speichern", "regeln-speichern", "du speicherst deine bearbeitete CLAUDE.md"),
                ("/api/regeln/auslagern", "regeln-auslagern", "du nimmst die CLAUDE.md aus GitHub, sie liegt nur noch auf dem Tower"),
            ] {
                let inhalt = format!(r#"{{"projekt": "beispiel", "art": "{art}", "text": " {datei}", "hinweis": " nur kurz "}}"#);
                assert_eq!(post.senden(pfad, &inhalt).await, (StatusCode::OK, OK.to_owned()), "{pfad}");
                let briefe = post.briefe("srv/auftrag/wunsch");
                let soll = format!(r##"{{"art": "{art}", "projekt": "beispiel", "text": "# Regeln\n\n- Immer prüfen und sauber arbeiten", "hinweis": "nur kurz"}}"##);
                assert!(briefe.contains(&soll), "{pfad}: {briefe:?}");
                assert!(post.tagebuch().last().expect("Zeile").contains(tagebuch), "{pfad}");
            }
        }

        #[tokio::test]
        async fn regeln_ordnen_wird_zu_regeln_mit_festem_hinweis() {
            let post = annahme("regeln-ordnen");
            assert_eq!(post.senden("/api/regeln/ordnen", r#"{"projekt": "beispiel", "art": "regeln-ordnen", "text": "- Eine Regel", "hinweis": "wird ersetzt"}"#).await.0, StatusCode::OK);
            let briefe = post.briefe("srv/auftrag/wunsch");
            let brief = &briefe[0];
            assert!(brief.starts_with(r#"{"art": "regeln", "projekt": "beispiel", "text": "- Eine Regel", "hinweis": "Baue die CLAUDE.md in das feste Tower-System um. Sie hat danach genau diese Abschnitte in dieser Reihenfolge, jeweils als Überschrift mit ##: Projekt (Was das Projekt ist und wofür es da ist); Muss (Was jede KI immer tun muss); Verboten (Was nie passieren darf); Befehle (Wie man baut, testet und prüft); "#), "{brief}");
            assert!(brief.ends_with(r#". Jede Regel ist eine eigene Zeile mit \"- \" am Anfang, ein klarer Satz. Behalte jede bestehende Regel und jede Wächter-Angabe, sortiere sie nur in den passenden Kasten, fasse doppelte zusammen. Nichts erfinden."}"#), "{brief}");
            assert!(!brief.contains("wird ersetzt"));
            assert!(post.tagebuch()[0].contains("du lässt die CLAUDE.md von Sonnet prüfen und ins Tower-System einsortieren"));
        }

        #[tokio::test]
        async fn regeln_lehnen_jede_regel_einzeln_ab_mit_gegenprobe() {
            let post = annahme("regeln-regeln");
            let unbekannt = (StatusCode::UNPROCESSABLE_ENTITY, fehler("invalid", "Diese Anfrage gibt es nicht."));
            for inhalt in [
                r#"{"projekt": "fremd", "art": "regeln", "text": "x"}"#,
                r#"{"projekt": "beispiel", "art": "regeln-helfen"}"#,
                r#"{"projekt": "beispiel"}"#,
                r#"{"art": "regeln"}"#,
                r#"{"projekt": "beispiel", "art": "auftrag-bauen"}"#,
            ] {
                assert_eq!(post.senden("/api/regeln", inhalt).await, unbekannt, "{inhalt}");
            }
            let zu = (StatusCode::UNPROCESSABLE_ENTITY, fehler("invalid", "Die CLAUDE.md ist leer oder zu lang."));
            let kurz = "y".repeat(19);
            let genau = "y".repeat(20);
            let gross = "y".repeat(60_001);
            let grenze = "y".repeat(60_000);
            for text in [kurz.as_str(), "", "   ", gross.as_str()] {
                let art = if text.len() > 100 { "regeln" } else { "regeln-speichern" };
                assert_eq!(post.senden("/api/regeln/speichern", &format!(r#"{{"projekt": "beispiel", "art": "{art}", "text": "{text}"}}"#)).await, zu, "{}", text.len());
            }
            assert_eq!(post.senden("/api/regeln/speichern", &format!(r#"{{"projekt": "beispiel", "art": "regeln-speichern", "text": "{genau}"}}"#)).await.0, StatusCode::OK);
            assert_eq!(post.senden("/api/regeln", &format!(r#"{{"projekt": "beispiel", "art": "regeln", "text": "{grenze}"}}"#)).await.0, StatusCode::OK);
            assert_eq!(post.senden("/api/regeln/verwerfen", r#"{"projekt": "beispiel", "art": "regeln-verwerfen"}"#).await.0, StatusCode::OK, "leerer Text ist beim Verwerfen erlaubt");
            let lang = "h".repeat(2500);
            assert_eq!(post.senden("/api/regeln/uebernehmen", &format!(r#"{{"projekt": "beispiel", "art": "regeln-uebernehmen", "hinweis": "{lang}"}}"#)).await.0, StatusCode::OK);
            let briefe = post.briefe("srv/auftrag/wunsch");
            assert_eq!(briefe.len(), 4);
            assert!(
                briefe.iter().any(|brief| brief.contains(r#""art": "regeln-uebernehmen""#) && brief.ends_with(&format!(r#""hinweis": "{}"}}"#, "h".repeat(2000)))),
                "Hinweis wird auf 2000 Zeichen gekürzt"
            );
        }

        #[tokio::test]
        async fn anweisungen_merken_und_loeschen_wie_python() {
            let post = annahme("anweisungen");
            let (status, text) = post.senden("/api/anweisung", r#"{"text": "  Immer Tests schreiben  "}"#).await;
            assert_eq!(status, StatusCode::OK);
            let kennung = text.split('"').nth(3).expect("Kennung").to_owned();
            assert_eq!(kennung.len(), 10);
            assert_eq!(text, format!(r#"{{"id": "{kennung}", "text": "Immer Tests schreiben", "zeit": 1000000.0}}"#));
            let gespeichert = fs::read_to_string(post.ordner("srv/seite/anweisungen.json")).expect("Anweisungen");
            assert!(gespeichert.contains("Immer Tests schreiben"), "{gespeichert}");
            assert!(post.tagebuch()[0].contains(r#""art": "anweisung""#) && post.tagebuch()[0].contains("neu: Immer Tests schreiben"));
            let (status, text) = post.senden("/api/anweisung/loeschen", &format!(r#"{{"id": "{kennung}"}}"#)).await;
            assert_eq!((status, text), (StatusCode::OK, format!(r#"{{"id": "{kennung}"}}"#)));
            assert!(post.tagebuch()[1].contains("gelöscht: Immer Tests schreiben"));
            let weg = (StatusCode::NOT_FOUND, fehler("not_found", "Diese Anweisung gibt es nicht mehr."));
            assert_eq!(post.senden("/api/anweisung/loeschen", &format!(r#"{{"id": "{kennung}"}}"#)).await, weg);
            for inhalt in ["{}", r#"{"id": 5}"#, r#"{"id": ""}"#] {
                assert_eq!(post.senden("/api/anweisung/loeschen", inhalt).await, weg, "{inhalt}");
            }
            assert_eq!(post.tagebuch().len(), 2);
        }

        #[tokio::test]
        async fn anweisung_merken_lehnt_jede_regel_einzeln_ab_mit_gegenprobe() {
            let post = annahme("anweisung-regeln");
            let laenge = (StatusCode::UNPROCESSABLE_ENTITY, fehler("invalid", "Die Anweisung ist 3 bis 500 Zeichen lang."));
            for text in ["", "ab", "  ab  ", &"z".repeat(501)] {
                assert_eq!(post.senden("/api/anweisung", &format!(r#"{{"text": "{text}"}}"#)).await, laenge, "{}", text.len());
            }
            assert_eq!(post.senden("/api/anweisung", "{}").await, laenge);
            assert_eq!(post.senden("/api/anweisung", r#"{"text": "abc"}"#).await.0, StatusCode::OK);
            assert_eq!(post.senden("/api/anweisung", &format!(r#"{{"text": "{}"}}"#, "z".repeat(500))).await.0, StatusCode::OK);
            let liste: Vec<String> = (0..29).map(|nummer| format!(r#"{{"id": "{nummer}", "text": "Regel {nummer}", "zeit": 1.0}}"#)).collect();
            post.datei("srv/seite/anweisungen.json", &format!("[{}]", liste.join(", ")));
            assert_eq!(post.senden("/api/anweisung", r#"{"text": "Die dreißigste"}"#).await.0, StatusCode::OK);
            let voll = (StatusCode::UNPROCESSABLE_ENTITY, fehler("invalid", "Es gibt höchstens 30 Anweisungen."));
            assert_eq!(post.senden("/api/anweisung", r#"{"text": "Die einunddreißigste"}"#).await, voll);
            assert_eq!(post.tagebuch().len(), 3);
        }

        #[tokio::test]
        async fn freigabe_entscheiden_prueft_art_status_und_sha() {
            let post = annahme("freigabe-entscheiden");
            let art = (StatusCode::CONFLICT, fehler("conflict", "Diese Entscheidung gibt es nicht."));
            let alt = (StatusCode::CONFLICT, fehler("conflict", "Der Vorschlag hat sich inzwischen geändert. Bitte die Seite neu laden."));
            post.datei("srv/auftrag/stand.json", r#"{"beispiel": {"status": "wartet", "sha": "abc123"}}"#);
            for inhalt in ["{}", r#"{"art": "loeschen", "projekt": "beispiel", "sha": "abc123"}"#, r#"{"projekt": "beispiel", "sha": "abc123"}"#] {
                assert_eq!(post.senden("/api/entscheidung", inhalt).await, art, "{inhalt}");
            }
            for inhalt in [
                r#"{"art": "freigeben", "projekt": "beispiel", "sha": "anders"}"#,
                r#"{"art": "freigeben", "projekt": "beispiel"}"#,
                r#"{"art": "freigeben", "projekt": "fremd", "sha": "abc123"}"#,
                r#"{"art": "nochmal", "projekt": "beispiel", "sha": "abc123"}"#,
            ] {
                assert_eq!(post.senden("/api/entscheidung", inhalt).await, alt, "{inhalt}");
            }
            assert!(post.briefe("srv/auftrag/entscheidung").is_empty() && post.tagebuch().is_empty());
            assert_eq!(post.senden("/api/entscheidung", r#"{"art": "ablehnen", "projekt": "beispiel", "sha": "abc123", "grund": "  zu laut  "}"#).await, (StatusCode::OK, OK.to_owned()));
            assert_eq!(post.senden("/api/entscheidung", r#"{"art": "freigeben", "projekt": "beispiel", "sha": "abc123"}"#).await.0, StatusCode::OK);
            assert_eq!(
                post.briefe("srv/auftrag/entscheidung"),
                vec![r#"{"art": "ablehnen", "projekt": "beispiel", "sha": "abc123", "grund": "zu laut"}"#, r#"{"art": "freigeben", "projekt": "beispiel", "sha": "abc123", "grund": ""}"#]
            );
            let buch = post.tagebuch();
            assert!(buch[0].contains("ablehnen: zu laut") && buch[0].contains(r#""projekt": "beispiel""#), "{}", buch[0]);
            assert!(buch[1].contains(r#""text": "freigeben""#), "{}", buch[1]);
            post.datei("srv/auftrag/stand.json", r#"{"beispiel": {"status": "frage", "sha": "abc123"}}"#);
            assert_eq!(post.senden("/api/entscheidung", r#"{"art": "freigeben", "projekt": "beispiel", "sha": "abc123"}"#).await, alt);
            assert_eq!(post.senden("/api/entscheidung", r#"{"art": "nochmal", "projekt": "beispiel", "sha": "abc123"}"#).await.0, StatusCode::OK);
            assert_eq!(post.senden("/api/entscheidung", r#"{"art": "verwerfen", "projekt": "beispiel", "sha": "abc123"}"#).await.0, StatusCode::OK);
        }

        #[tokio::test]
        async fn neues_gespraech_schreibt_die_tagebuchzeile_neu() {
            let post = annahme("gespraech-neu");
            assert_eq!(post.senden("/api/chat/neu", "{}").await, (StatusCode::OK, OK.to_owned()));
            let buch = post.tagebuch();
            assert_eq!(buch.len(), 1);
            assert!(buch[0].contains(r#""art": "neu""#) && buch[0].contains("neues Gespräch"), "{}", buch[0]);
            assert!(post.briefe("srv/auftrag/wunsch").is_empty());
        }

        const KI_SCHLUESSEL: &str = "sk-ant-api03-ServerAttrappe0123456789";
        const TOKEN_NEU: &str = "ghp_ServerToken0123456789abcdefABCDEF";
        const LAGE: &str = r#"{"projekte": [{"kennung": "beispiel", "titel": "Beispiel", "regeln": {"x": 1}, "einrichtung": 1, "moment": 2, "roadmap": 3, "erledigt": [], "kostenbuch": {}, "kasse": 4}], "ki": {"monat": "1 $", "arbeitet_gerade": [{"was": "Prüfung beispiel", "seit": "5 Min"}]}}"#;
        const KEIN_REPO: &str = "zuerst das Repo als BESITZER/NAME eintragen";
        const WERT_FALSCH: &str = "Der Schlüssel sieht nicht richtig aus (20 bis 300 Zeichen, ohne Leerzeichen).";

        fn dienste_fuer(wurzel: &Path, ki: &Arc<Kiattrappe>, netz: &Arc<Netzattrappe>, frist: Duration) -> Dienste {
            fs::create_dir_all(wurzel.join(".config/pruef")).expect("Schlüsselordner");
            fs::write(wurzel.join(".config/pruef/anthropic-key"), format!("{KI_SCHLUESSEL}\n")).expect("Schlüssel");
            let hilfe = KiHilfe::mit(Geteiltki(Arc::clone(ki)), wurzel.join(".config/pruef/anthropic-key"), wurzel.join("anthropic-sperre.json"), || 1_000_000.0)
                .mit_werkstatt(Prozesse, Kiorte::unter(wurzel));
            Dienste::mit(wurzel.to_path_buf(), hilfe, Arc::clone(netz), Arc::new(|| JsonLeser::lesen(LAGE.as_bytes())), frist)
        }

        struct Dienstwerk {
            post: Postfach,
            ki: Arc<Kiattrappe>,
            netz: Arc<Netzattrappe>,
        }

        fn dienstwerk(name: &str, ki: &[(&str, f64)], netz: Vec<Result<Netzantwort, Netzfehler>>, frist: Duration) -> Dienstwerk {
            let (ki, netz) = (Arc::new(Kiattrappe::mit(ki)), Arc::new(Netzattrappe::mit(netz)));
            let (fuer_ki, fuer_netz) = (Arc::clone(&ki), Arc::clone(&netz));
            let post = annahme_mit(name, move |wurzel| Some(dienste_fuer(wurzel, &fuer_ki, &fuer_netz, frist)));
            Dienstwerk { post, ki, netz }
        }

        fn kurz(name: &str, ki: &[(&str, f64)]) -> Dienstwerk {
            dienstwerk(name, ki, Vec::new(), Duration::from_millis(600))
        }

        fn liste(post: &Postfach) -> JsonWert {
            JsonLeser::lesen(fs::read_to_string(post.ordner("srv/seite/projekte.json")).expect("Projektliste").as_bytes()).expect("JSON")
        }

        fn gesuch_netz(code: u16, inhalt: &str) -> Result<Netzantwort, Netzfehler> {
            Netzattrappe::antwort(code, inhalt.as_bytes())
        }

        #[tokio::test]
        async fn chat_fragt_die_ki_mit_gekuerzter_lage_und_antwortet_wie_python() {
            let werk = kurz("chat-ok", &[("Es läuft alles.\nANWEISUNG: Immer testen\nAKTION: pruefen beispiel", 0.25)]);
            let (status, text) = werk.post.senden("/api/chat", r#"{"text": "  Wie läuft es?  "}"#).await;
            assert_eq!(status, StatusCode::OK, "{text}");
            let antwort = JsonLeser::lesen(text.as_bytes()).expect("JSON");
            assert_eq!(antwort.feld("antwort"), Some(&JsonWert::Text("Es läuft alles.".into())));
            assert_eq!(antwort.feld("vorschlag"), Some(&JsonWert::Text("Immer testen".into())));
            assert!(text.contains(r#""aktionen": [{"art": "pruefen", "projekt": "beispiel", "text": "Prüfung jetzt starten: Beispiel"}]"#), "{text}");
            assert!(text.contains(r#""kosten": 0.25"#), "{text}");
            let fragen = werk.ki.fragen();
            assert_eq!(fragen.len(), 1);
            assert_eq!((fragen[0].0.as_str(), fragen[0].3.as_str()), ("sonnet", KI_SCHLUESSEL));
            let auftrag = &fragen[0].2;
            assert!(
                auftrag.contains(r#"{"projekte": [{"kennung": "beispiel", "titel": "Beispiel", "kasse": 4}], "ki": {"monat": "1 $"}}"#),
                "Lage ohne die sechs Felder und ohne arbeitet_gerade: {auftrag}"
            );
            assert!(auftrag.contains("- Prüfung beispiel (seit 5 Min)") && auftrag.contains("Wie läuft es?"), "{auftrag}");
            assert!(!auftrag.contains("kostenbuch") && !auftrag.contains("arbeitet_gerade"));
            let buch = werk.post.tagebuch();
            assert_eq!(buch.len(), 2);
            assert!(buch[0].contains(r#""art": "du""#) && buch[0].contains("Wie läuft es?"), "{}", buch[0]);
            assert!(buch[1].contains(r#""art": "antwort""#) && buch[1].contains("Es läuft alles."), "{}", buch[1]);
            let kasse = fs::read_to_string(werk.post.ordner("srv/pruef/strecke/ki-kasse.json")).expect("Kasse");
            assert!(kasse.contains("\"chat\""), "Kosten im Konto chat gebucht: {kasse}");
        }

        #[tokio::test]
        async fn chat_lehnt_leere_und_zu_lange_fragen_ab_und_meldet_fehlende_ki_als_503() {
            let werk = kurz("chat-regeln", &[("Antwort", 0.1)]);
            let zu = (StatusCode::UNPROCESSABLE_ENTITY, fehler("invalid", "Die Frage ist 1 bis 2000 Zeichen lang."));
            let lang = "f".repeat(2001);
            for inhalt in ["{}".to_owned(), r#"{"text": "   "}"#.to_owned(), r#"{"text": null}"#.to_owned(), format!(r#"{{"text": "{lang}"}}"#)] {
                assert_eq!(werk.post.senden("/api/chat", &inhalt).await, zu, "{}", inhalt.len());
            }
            assert!(werk.ki.fragen().is_empty() && werk.post.tagebuch().is_empty(), "abgelehnte Fragen kosten nichts");
            let genau = "f".repeat(2000);
            assert_eq!(werk.post.senden("/api/chat", &format!(r#"{{"text": "{genau}"}}"#)).await.0, StatusCode::OK);
            fs::remove_file(werk.post.ordner(".config/pruef/anthropic-key")).expect("Schlüssel weg");
            let (status, text) = werk.post.senden("/api/chat", r#"{"text": "Noch eine Frage"}"#).await;
            assert_eq!((status, text), (StatusCode::SERVICE_UNAVAILABLE, fehler("ki", "Auf dem Tower fehlt der API-Schlüssel.")));
            assert_eq!(werk.ki.fragen().len(), 1, "ohne Schlüssel keine Anfrage");
        }

        #[tokio::test]
        async fn regelhilfe_nimmt_die_letzten_sechs_verlaufszeilen_und_liefert_bausteine() {
            let werk = kurz("regelhilfe", &[("Ich schlage das vor.\nBAUSTEIN: Muss | Immer Tests schreiben", 0.1)]);
            let lang = "ä".repeat(600);
            let verlauf: Vec<String> = (0..8).map(|stelle| format!(r#"{{"wer": "{}", "text": "n{stelle}"}}"#, if stelle % 2 == 0 { "du" } else { "ki" })).collect();
            let inhalt = format!(r#"{{"projekt": "beispiel", "text": "Neue Regel bitte", "verlauf": [{}, 5, {{"wer": "du", "text": "{lang}"}}]}}"#, verlauf.join(", "));
            let (status, text) = werk.post.senden("/api/regeln/helfer", &inhalt).await;
            assert_eq!(status, StatusCode::OK, "{text}");
            assert!(text.contains(r#""antwort": "Ich schlage das vor.""#) && text.contains(r#""bausteine": [{"kasten": "Muss", "text": "Immer Tests schreiben"}]"#), "{text}");
            let auftrag = &werk.ki.fragen()[0].2;
            assert!(auftrag.contains(&format!("Mensch: n4\nHelfer: n5\nMensch: n6\nHelfer: n7\nMensch: {}\n\nNachricht", "ä".repeat(500))), "{auftrag}");
            assert!(!auftrag.contains("n3") && !auftrag.contains(&"ä".repeat(501)), "nur die letzten sechs, jede höchstens 500 Zeichen");
            assert!(auftrag.contains("Nachricht des Menschen:\nNeue Regel bitte"), "{auftrag}");
            assert_eq!(werk.ki.fragen()[0].0, "haiku", "der Regelhelfer fragt Haiku");
        }

        #[tokio::test]
        async fn regelhilfe_prueft_projekt_vor_nachricht_mit_gegenprobe() {
            let werk = kurz("regelhilfe-regeln", &[("Antwort", 0.1)]);
            let kein = (StatusCode::NOT_FOUND, fehler("not_found", "Dieses Projekt gibt es nicht."));
            for inhalt in [r#"{"projekt": "fremd", "text": "Hallo"}"#, r#"{"projekt": "fremd"}"#, r#"{"text": "Hallo"}"#] {
                assert_eq!(werk.post.senden("/api/regeln/helfer", inhalt).await, kein, "{inhalt}");
            }
            let zu = (StatusCode::UNPROCESSABLE_ENTITY, fehler("invalid", "Die Nachricht ist 1 bis 1000 Zeichen lang."));
            let lang = "x".repeat(1001);
            for text in ["", "   ", &lang] {
                assert_eq!(werk.post.senden("/api/regeln/helfer", &format!(r#"{{"projekt": "beispiel", "text": "{text}"}}"#)).await, zu, "{}", text.len());
            }
            assert!(werk.ki.fragen().is_empty());
            let genau = "x".repeat(1000);
            assert_eq!(werk.post.senden("/api/regeln/helfer", &format!(r#"{{"projekt": "beispiel", "text": "{genau}", "verlauf": "kaputt"}}"#)).await.0, StatusCode::OK);
            assert!(werk.ki.fragen()[0].2.contains("Bisheriges Gespräch:\nnoch keins"), "ein Verlauf, der keine Liste ist, zählt als leer");
        }

        #[tokio::test]
        async fn tresor_legt_briefe_und_tagebuch_wie_python() {
            let post = annahme("tresor-legen");
            let ok = (StatusCode::OK, OK.to_owned());
            assert_eq!(post.senden("/api/tresor", &format!(r#"{{"projekt": "beispiel", "art": "github-token", "wert": "  {TOKEN_NEU}  "}}"#)).await, ok);
            assert_eq!(post.senden("/api/tresor", &format!(r#"{{"projekt": "", "art": "anthropic-key", "wert": "{TOKEN_NEU}"}}"#)).await, ok);
            assert_eq!(post.senden("/api/tresor", &format!(r#"{{"art": "admin-key", "wert": "{TOKEN_NEU}"}}"#)).await, ok);
            assert_eq!(
                post.briefe("srv/auftrag/schluessel"),
                vec![
                    format!(r#"{{"projekt": "", "art": "admin-key", "wert": "{TOKEN_NEU}"}}"#),
                    format!(r#"{{"projekt": "", "art": "anthropic-key", "wert": "{TOKEN_NEU}"}}"#),
                    format!(r#"{{"projekt": "beispiel", "art": "github-token", "wert": "{TOKEN_NEU}"}}"#),
                ]
            );
            let buch = post.tagebuch();
            assert!(buch[0].contains(r#""art": "tresor""#) && buch[0].contains(r#""projekt": "beispiel""#) && buch[0].contains("GitHub-Token hineingelegt (Beispiel)"), "{}", buch[0]);
            assert!(buch[1].contains("API-Schlüssel (KI) hineingelegt (allgemein)") && buch[2].contains("Admin-Schlüssel (Console) hineingelegt (allgemein)"), "{buch:?}");
        }

        #[tokio::test]
        async fn tresor_lehnt_jede_regel_einzeln_ab_mit_gegenprobe() {
            let post = annahme("tresor-regeln");
            let falsch = |text: &str| (StatusCode::UNPROCESSABLE_ENTITY, fehler("invalid", text));
            let wert = "w".repeat(20);
            for (inhalt, soll) in [
                (format!(r#"{{"projekt": "beispiel", "art": "gibts-nicht", "wert": "{wert}"}}"#), "Diese Schlüsselart gibt es nicht."),
                (format!(r#"{{"projekt": "beispiel", "wert": "{wert}"}}"#), "Diese Schlüsselart gibt es nicht."),
                (format!(r#"{{"projekt": "fremd", "art": "github-token", "wert": "{wert}"}}"#), "Diesen Platz gibt es nicht."),
                (format!(r#"{{"projekt": "beispiel", "art": "admin-key", "wert": "{wert}"}}"#), "Diesen Platz gibt es nicht."),
                (r#"{"projekt": "beispiel", "art": "github-token", "wert": "kurz"}"#.to_owned(), WERT_FALSCH),
                (format!(r#"{{"projekt": "beispiel", "art": "github-token", "wert": "{} {}"}}"#, "a".repeat(15), "b".repeat(15)), WERT_FALSCH),
                (format!(r#"{{"projekt": "beispiel", "art": "github-token", "wert": "{}"}}"#, "w".repeat(301)), WERT_FALSCH),
                (format!(r#"{{"projekt": "beispiel", "art": "github-token", "wert": "{}"}}"#, "w".repeat(19)), WERT_FALSCH),
            ] {
                assert_eq!(post.senden("/api/tresor", &inhalt).await, falsch(soll), "{inhalt}");
            }
            assert!(post.briefe("srv/auftrag/schluessel").is_empty() && post.tagebuch().is_empty());
            for laenge in [20, 300] {
                let inhalt = format!(r#"{{"projekt": "beispiel", "art": "github-token", "wert": "{}"}}"#, "w".repeat(laenge));
                assert_eq!(post.senden("/api/tresor", &inhalt).await.0, StatusCode::OK, "{laenge}");
            }
        }

        #[tokio::test]
        async fn projekt_anlegen_schreibt_liste_briefe_und_tagebuch_wie_python() {
            let post = annahme("projekt-anlegen");
            let inhalt = format!(
                r#"{{"titel": "  Neues Ding  ", "github": " a/neues-ding ", "budget": 20, "schluessel": {{"github-token": "  {TOKEN_NEU}  ", "crates-token": "", "anthropic-key": null, "ignoriert": "x"}}}}"#
            );
            assert_eq!(post.senden("/api/projekt", &inhalt).await, (StatusCode::OK, r#"{"kennung": "neues-ding"}"#.to_owned()));
            let projekte = liste(&post);
            let eintrag = projekte.feld("projekte").and_then(|projekte| projekte.feld("neues-ding")).expect("Eintrag");
            assert_eq!(crate::JsonSchreiber::ZEILE.text(eintrag), r#"{"titel": "Neues Ding", "github": "a/neues-ding", "budget": 20.0}"#);
            assert!(projekte.feld("projekte").and_then(|projekte| projekte.feld("beispiel")).is_some(), "bestehende Projekte bleiben");
            assert_eq!(post.briefe("srv/auftrag/schluessel"), vec![format!(r#"{{"projekt": "neues-ding", "art": "github-token", "wert": "{TOKEN_NEU}"}}"#)]);
            assert_eq!(post.briefe("srv/auftrag/wunsch"), vec![r#"{"art": "moment", "projekt": "neues-ding"}"#, r#"{"art": "pruefen", "projekt": "neues-ding"}"#]);
            let buch = post.tagebuch();
            assert!(buch[0].contains("GitHub-Token hineingelegt (Neues Ding)") && buch[1].contains("neu angelegt: Neues Ding (a/neues-ding), Budget 20 $ im Monat"), "{buch:?}");
            assert!(buch[1].contains(r#""art": "projekt""#) && buch[1].contains(r#""projekt": "neues-ding""#), "{}", buch[1]);
        }

        #[tokio::test]
        async fn projekt_anlegen_lehnt_jede_regel_einzeln_ab_mit_gegenprobe() {
            let post = annahme("projekt-regeln");
            let falsch = |text: &str| (StatusCode::UNPROCESSABLE_ENTITY, fehler("invalid", text));
            for (inhalt, soll) in [
                (r#"{"titel": "x", "github": "a/neu", "budget": 10}"#, "Der Name ist 2 bis 40 Zeichen lang."),
                (r#"{"titel": "Neu", "github": "ohne-schraegstrich", "budget": 10}"#, "Das GitHub-Repo sieht aus wie BESITZER/NAME."),
                (r#"{"titel": "Neu", "github": "a/neu", "budget": 0}"#, "Das Budget liegt zwischen 1 und 10000 $."),
                (r#"{"titel": "Neu", "github": "a/neu"}"#, "Das Budget liegt zwischen 1 und 10000 $."),
                (r#"{"titel": "Neu", "github": "a/beispiel", "budget": 10}"#, "Dieses Repo ist schon angemeldet."),
                (r#"{"titel": "Neu", "github": "a/neu", "budget": 195}"#, "Im Gesamtbudget sind nur noch 190.00 $ frei."),
                (r#"{"titel": "Neu", "github": "a/neu", "budget": 10, "schluessel": {"github-token": "kurz"}}"#, "Der GitHub-Token sieht nicht richtig aus."),
                (r#"{"titel": "Neu", "github": "a/neu", "budget": 10, "schluessel": {"anthropic-key": "kurz kurz kurz kurz kurz"}}"#, "Der API-Schlüssel (KI) sieht nicht richtig aus."),
            ] {
                assert_eq!(post.senden("/api/projekt", inhalt).await, falsch(soll), "{inhalt}");
            }
            assert!(post.briefe("srv/auftrag/schluessel").is_empty() && post.briefe("srv/auftrag/wunsch").is_empty() && post.tagebuch().is_empty());
            assert_eq!(liste(&post).feld("projekte").map(|projekte| matches!(projekte, JsonWert::Tafel(paare) if paare.len() == 1)), Some(true), "nichts angelegt");
            assert_eq!(post.senden("/api/projekt", r#"{"titel": "Neu", "github": "a/neu", "budget": 190}"#).await.0, StatusCode::OK, "genau das Freie passt");
            let ohne_titel = r#"{"github": "a/neu2", "budget": 1}"#;
            assert_eq!(post.senden("/api/projekt", ohne_titel).await, falsch("Der Name ist 2 bis 40 Zeichen lang."));
        }

        #[tokio::test]
        async fn projekt_gruenden_braucht_konto_im_tresor_und_legt_alles_an() {
            let post = annahme("projekt-gruenden");
            let inhalt = r#"{"neu": true, "titel": "Ärger Test", "weg": "rust", "idee": "  Eine kleine Idee für ein Werkzeug  ", "budget": 15}"#;
            assert_eq!(post.senden("/api/projekt", inhalt).await, (StatusCode::UNPROCESSABLE_ENTITY, fehler("invalid", "Erst den GitHub-Token für alle Projekte in den Tresor legen.")));
            post.datei("srv/auftrag/tresor.json", r#"{"_:github-token": {"konto": "meister", "ok": true}}"#);
            for (inhalt, soll) in [
                (
                    r#"{"neu": true, "titel": "Ärger Test", "weg": "cobol", "idee": "Eine kleine Idee für ein Werkzeug", "budget": 15}"#,
                    "Für ein neues Projekt: Weg ist Rust, Rust + WebAssembly, Python oder Vanilla JS.",
                ),
                (r#"{"neu": true, "titel": "Ärger Test", "weg": "rust", "idee": "zu kurz", "budget": 15}"#, "Für ein neues Projekt: die Idee hat 10 bis 2000 Zeichen."),
                (r#"{"neu": true, "titel": "Ärger Test", "weg": "rust", "idee": "Eine kleine Idee für ein Werkzeug", "budget": 500}"#, "Im Gesamtbudget sind nur noch 190.00 $ frei."),
                (
                    r#"{"neu": true, "titel": "$$", "weg": "rust", "idee": "Eine kleine Idee für ein Werkzeug", "budget": 15}"#,
                    "Für ein neues Projekt: Name aus Buchstaben, Ziffern, Leerzeichen, Punkt, Binde- und Unterstrich.",
                ),
            ] {
                assert_eq!(post.senden("/api/projekt", inhalt).await, (StatusCode::UNPROCESSABLE_ENTITY, fehler("invalid", soll)), "{inhalt}");
            }
            assert!(post.briefe("srv/auftrag/entscheidung").is_empty());
            assert_eq!(post.senden("/api/projekt", inhalt).await, (StatusCode::OK, r#"{"kennung": "aerger-test"}"#.to_owned()));
            let projekte = liste(&post);
            let eintrag = projekte.feld("projekte").and_then(|projekte| projekte.feld("aerger-test")).expect("Eintrag");
            assert_eq!(
                crate::JsonSchreiber::ZEILE.text(eintrag),
                r#"{"titel": "Ärger Test", "github": "meister/aerger-test", "budget": 15.0, "gruendung": {"weg": "rust", "idee": "Eine kleine Idee für ein Werkzeug", "zeit": 1000000.0}}"#
            );
            assert_eq!(post.briefe("srv/auftrag/entscheidung"), vec![r#"{"art": "gruenden", "projekt": "aerger-test"}"#]);
            assert!(post.briefe("srv/auftrag/wunsch").is_empty(), "Gründen wirft keinen Moment- und Prüfbrief");
            let buch = post.tagebuch();
            assert!(buch[0].contains("wird gegründet: Ärger Test (Rust) als meister/aerger-test, Budget 15 $ im Monat") && buch[0].contains(r#""projekt": "aerger-test""#), "{buch:?}");
        }

        #[tokio::test]
        async fn projekt_entfernen_prueft_name_auftrag_und_freigabe_und_raeumt_auf() {
            let post = annahme("projekt-entfernen");
            post.datei(
                "srv/pruef/strecke/ki-kasse.json",
                r#"{"monat": "1970-01", "konten": {"beispiel": {"kosten": 0.5, "tage": {}, "reparaturen": {}}, "chat": {"kosten": 1.0, "tage": {}, "reparaturen": {}}}}"#,
            );
            assert!(fs::read_to_string(post.ordner("srv/pruef/strecke/ki-kasse.json")).expect("Kasse").contains("beispiel"));
            assert_eq!(
                post.senden("/api/projekt/entfernen", r#"{"projekt": "fremd", "bestaetigung": "Beispiel"}"#).await,
                (StatusCode::NOT_FOUND, fehler("not_found", "Dieses Projekt gibt es nicht."))
            );
            let name = (StatusCode::UNPROCESSABLE_ENTITY, fehler("invalid", "Zur Bestätigung den Namen des Projekts genau eintippen."));
            for inhalt in [r#"{"projekt": "beispiel"}"#, r#"{"projekt": "beispiel", "bestaetigung": "beispiel"}"#, r#"{"projekt": "beispiel", "bestaetigung": " Beispiel"}"#] {
                assert_eq!(post.senden("/api/projekt/entfernen", inhalt).await, name, "{inhalt}");
            }
            let inhalt = r#"{"projekt": "beispiel", "bestaetigung": "Beispiel"}"#;
            post.datei("srv/pruef/strecke/zustand.json", r#"{"beispiel": {"auftrag": {"status": "baut"}}}"#);
            assert_eq!(post.senden("/api/projekt/entfernen", inhalt).await, (StatusCode::CONFLICT, fehler("busy", "Erst den laufenden Auftrag abbrechen.")));
            post.datei("srv/pruef/strecke/zustand.json", r#"{"beispiel": {"auftrag": {}}}"#);
            post.datei("srv/auftrag/stand.json", r#"{"beispiel": {"status": "wartet"}}"#);
            assert_eq!(post.senden("/api/projekt/entfernen", inhalt).await, (StatusCode::CONFLICT, fehler("busy", "Erst die offene Freigabe abschließen.")));
            assert!(post.briefe("srv/auftrag/wunsch").is_empty() && liste(&post).feld("projekte").and_then(|projekte| projekte.feld("beispiel")).is_some(), "bis hierher blieb alles stehen");
            post.datei("srv/auftrag/stand.json", r#"{"beispiel": {"status": "fertig"}}"#);
            assert_eq!(post.senden("/api/projekt/entfernen", inhalt).await, (StatusCode::OK, OK.to_owned()));
            assert!(liste(&post).feld("projekte").and_then(|projekte| projekte.feld("beispiel")).is_none());
            let kasse = fs::read_to_string(post.ordner("srv/pruef/strecke/ki-kasse.json")).expect("Kasse");
            assert!(!kasse.contains("\"beispiel\"") && kasse.contains("\"chat\""), "nur das Konto des Projekts gestrichen: {kasse}");
            for ordner in ["srv/auftrag/wunsch", "srv/auftrag/entscheidung", "srv/auftrag/schluessel", "srv/auftrag/vorschau"] {
                let _ = fs::create_dir_all(post.ordner(ordner));
                assert_eq!(post.briefe(ordner), vec![r#"{"art": "entfernen", "projekt": "beispiel"}"#], "{ordner}");
            }
            assert!(post.tagebuch()[0].contains("Beispiel wird vom Tower entfernt (GitHub und crates.io bleiben)"));
        }

        #[tokio::test]
        async fn projekt_gruenden_und_entfernen_halten_die_grenzen_des_vergleichs_mit_python() {
            let post = annahme("projekt-vergleich");
            post.datei("srv/auftrag/tresor.json", r#"{"_:github-token": {"konto": "meister", "ok": true}}"#);
            let falsch = |text: &str| (StatusCode::UNPROCESSABLE_ENTITY, fehler("invalid", text));
            let gruenden = |neu: &str, titel: &str, idee: &str| format!(r#"{{"neu": {neu}, "titel": "{titel}", "weg": "python", "idee": "{idee}", "budget": 1}}"#);
            let idee = "Eine kleine Idee";
            for neu in ["0", r#""""#, "null", "false", "[]", "{}"] {
                assert_eq!(post.senden("/api/projekt", &gruenden(neu, "Falsch Neu", idee)).await, falsch("Das GitHub-Repo sieht aus wie BESITZER/NAME."), "neu {neu}");
            }
            assert!(post.briefe("srv/auftrag/entscheidung").is_empty() && post.briefe("srv/auftrag/wunsch").is_empty(), "falsches neu legt nichts an");
            for (neu, titel) in [("true", "Bau 1"), (r#""ja""#, "Bau 2"), ("1", "Bau 3"), ("[1]", "Bau 4"), (r#"{"a": 1}"#, "Bau 5")] {
                let soll = format!(r#"{{"kennung": "{}"}}"#, titel.to_lowercase().replace(' ', "-"));
                assert_eq!(post.senden("/api/projekt", &gruenden(neu, titel, idee)).await, (StatusCode::OK, soll), "neu {neu}");
            }
            assert_eq!(post.senden("/api/projekt", &gruenden("true", "Bau 6", &"y".repeat(9))).await, falsch("Für ein neues Projekt: die Idee hat 10 bis 2000 Zeichen."));
            assert_eq!(post.senden("/api/projekt", &gruenden("true", "  Bau 1  ", idee)).await, falsch("Dieses Repo ist schon angemeldet."));
            assert_eq!(post.senden("/api/projekt", &gruenden("true", "bau 1", idee)).await, falsch("Dieses Repo ist schon angemeldet."));
            assert_eq!(post.senden("/api/projekt", &gruenden("true", "Bau 6", &"y".repeat(2001))).await.0, StatusCode::OK, "Idee über 2000 Zeichen wird gekürzt");
            let lang = liste(&post)
                .feld("projekte")
                .and_then(|projekte| projekte.feld("bau-6"))
                .and_then(|eintrag| eintrag.feld("gruendung"))
                .and_then(|gruendung| gruendung.feld("idee"))
                .map(|idee| crate::Projektliste::wort(Some(idee)));
            assert_eq!(lang.map(|text| text.chars().count()), Some(2000));
            for nummer in 7..=11 {
                assert_eq!(post.senden("/api/projekt", &gruenden("true", &format!("Bau {nummer}"), idee)).await.0, StatusCode::OK, "{nummer}");
            }
            let grenze = falsch("Es gibt höchstens 12 Projekte.");
            assert_eq!(post.senden("/api/projekt", &gruenden("true", "Bau 12", idee)).await, grenze);
            assert_eq!(post.senden("/api/projekt", r#"{"titel": "Bau 12", "github": "meister/bau-12", "budget": 1}"#).await, grenze);
            assert_eq!(post.senden("/api/projekt", &gruenden("true", "Bau 1", idee)).await, grenze, "die Grenze steht vor dem doppelten Repo");
            for (kennung, wert) in [("bau-1", r#"{"a": 1}"#), ("bau-2", "[1]"), ("bau-3", "true"), ("bau-4", "1"), ("bau-5", r#""x""#)] {
                post.datei("srv/pruef/strecke/zustand.json", &format!(r#"{{"{kennung}": {{"auftrag": {wert}}}}}"#));
                let titel = format!("Bau {}", &kennung[4..]);
                let inhalt = format!(r#"{{"projekt": "{kennung}", "bestaetigung": "{titel}"}}"#);
                assert_eq!(post.senden("/api/projekt/entfernen", &inhalt).await, (StatusCode::CONFLICT, fehler("busy", "Erst den laufenden Auftrag abbrechen.")), "{wert}");
            }
            for (nummer, wert) in ["{}", "[]", "0", r#""""#, "false", "null"].iter().enumerate() {
                let kennung = format!("bau-{}", nummer + 6);
                post.datei("srv/pruef/strecke/zustand.json", &format!(r#"{{"{kennung}": {{"auftrag": {wert}}}}}"#));
                let inhalt = format!(r#"{{"projekt": "{kennung}", "bestaetigung": "Bau {}"}}"#, nummer + 6);
                assert_eq!(post.senden("/api/projekt/entfernen", &inhalt).await, (StatusCode::OK, OK.to_owned()), "{wert}");
            }
            assert_eq!(post.senden("/api/projekt", &gruenden("true", "Bau 12", idee)).await.0, StatusCode::OK, "nach dem Entfernen ist wieder Platz");
        }

        #[tokio::test]
        async fn projekt_aendern_setzt_name_budget_und_schluessel() {
            let post = annahme("projekt-aendern");
            let inhalt = format!(r#"{{"projekt": "beispiel", "titel": "  Neuer Name  ", "budget": 25, "schluessel": {{"crates-token": "cio{TOKEN_NEU}"}}}}"#);
            assert_eq!(post.senden("/api/projekt/aendern", &inhalt).await, (StatusCode::OK, OK.to_owned()));
            let projekte = liste(&post);
            let eintrag = projekte.feld("projekte").and_then(|projekte| projekte.feld("beispiel")).expect("Eintrag");
            assert_eq!(crate::JsonSchreiber::ZEILE.text(eintrag), r#"{"titel": "Neuer Name", "github": "a/beispiel", "budget": 25.0}"#);
            assert_eq!(post.briefe("srv/auftrag/schluessel"), vec![format!(r#"{{"projekt": "beispiel", "art": "crates-token", "wert": "cio{TOKEN_NEU}"}}"#)]);
            let buch = post.tagebuch();
            assert!(buch[0].contains("crates.io-Token hineingelegt (Neuer Name)") && buch[1].contains("geändert: Neuer Name, Budget 25 $ im Monat"), "{buch:?}");
            let falsch = |text: &str| (StatusCode::UNPROCESSABLE_ENTITY, fehler("invalid", text));
            assert_eq!(post.senden("/api/projekt/aendern", r#"{"projekt": "fremd", "titel": "Ab", "budget": 5}"#).await, (StatusCode::NOT_FOUND, fehler("not_found", "Dieses Projekt gibt es nicht.")));
            for (inhalt, soll) in [
                (r#"{"projekt": "beispiel", "titel": "a", "budget": 5}"#, "Der Name ist 2 bis 40 Zeichen lang."),
                (r#"{"projekt": "beispiel", "titel": "Ab", "budget": "abc"}"#, "Das Budget liegt zwischen 1 und 10000 $."),
                (r#"{"projekt": "beispiel", "titel": "Ab", "budget": 0.5}"#, "Das Budget liegt zwischen 1 und 10000 $."),
                (r#"{"projekt": "beispiel", "titel": "Ab"}"#, "Das Budget liegt zwischen 1 und 10000 $."),
                (r#"{"projekt": "beispiel", "titel": "Ab", "budget": 500}"#, "Im Gesamtbudget sind nur noch 200.00 $ frei."),
                (r#"{"projekt": "beispiel", "titel": "Ab", "budget": 5, "schluessel": {"github-token": "kurz"}}"#, "Der GitHub-Token sieht nicht richtig aus."),
            ] {
                assert_eq!(post.senden("/api/projekt/aendern", inhalt).await, falsch(soll), "{inhalt}");
            }
            assert_eq!((post.tagebuch().len(), post.briefe("srv/auftrag/schluessel").len()), (2, 1), "abgelehnte Änderungen schreiben nichts");
            let zu_lang = "T".repeat(41);
            assert_eq!(post.senden("/api/projekt/aendern", &format!(r#"{{"projekt": "beispiel", "titel": "{zu_lang}", "budget": 5}}"#)).await, falsch("Der Name ist 2 bis 40 Zeichen lang."));
            assert_eq!(
                post.senden("/api/projekt/aendern", &format!(r#"{{"projekt": "beispiel", "titel": "{}", "budget": 200}}"#, "T".repeat(40))).await.0,
                StatusCode::OK,
                "40 Zeichen und das ganze Freie passen"
            );
        }

        #[tokio::test]
        async fn projekt_aendern_schreibt_listen_und_tafeln_als_python_str() {
            let post = annahme("projekt-aendern-darstellung");
            for (titel, soll) in [
                (r#"["abc"]"#, "['abc']"),
                (r#"["it's"]"#, r#"["it's"]"#),
                (r#"["a'b\"c"]"#, r#"['a\'b"c']"#),
                (r#"["x\\y\nz"]"#, r"['x\\y\nz']"),
                (r#"{"a": [1, true, null, 2.5], "a": "zwei", "b": {}}"#, "{'a': 'zwei', 'b': {}}"),
                (r#"[1, false, null, 1.0, "ä"]"#, "[1, False, None, 1.0, 'ä']"),
                (r#"["\u0001"]"#, r"['\x01']"),
                (r#"true"#, "True"),
                (r#"12345"#, "12345"),
            ] {
                let inhalt = format!(r#"{{"projekt": "beispiel", "titel": {titel}, "budget": 25}}"#);
                assert_eq!(post.senden("/api/projekt/aendern", &inhalt).await, (StatusCode::OK, OK.to_owned()), "{inhalt}");
                let projekte = liste(&post);
                let eintrag = projekte.feld("projekte").and_then(|projekte| projekte.feld("beispiel")).expect("Eintrag");
                assert_eq!(eintrag.feld("titel"), Some(&JsonWert::Text(soll.to_owned())), "{titel}");
                assert!(
                    post.tagebuch().last().is_some_and(|zeile| zeile.contains(&format!("geändert: {}, Budget", soll.replace('\\', "\\\\").replace('"', "\\\"")))),
                    "{titel}: {:?}",
                    post.tagebuch()
                );
            }
            let inhalt = r#"{"projekt": "beispiel", "titel": "  [kein Python]  ", "budget": 25}"#;
            assert_eq!(post.senden("/api/projekt/aendern", inhalt).await, (StatusCode::OK, OK.to_owned()));
            let projekte = liste(&post);
            assert_eq!(
                projekte.feld("projekte").and_then(|projekte| projekte.feld("beispiel")).and_then(|eintrag| eintrag.feld("titel")),
                Some(&JsonWert::Text("[kein Python]".to_owned())),
                "Gegenprobe: ein Text bleibt ein Text"
            );
            let leer = r#"{"projekt": "beispiel", "titel": [], "budget": 25}"#;
            assert_eq!(
                post.senden("/api/projekt/aendern", leer).await,
                (StatusCode::UNPROCESSABLE_ENTITY, fehler("invalid", "Der Name ist 2 bis 40 Zeichen lang.")),
                "leere Liste ist falsch wie in Python"
            );
        }

        #[tokio::test]
        async fn budget_setzt_projekt_chat_und_teilung_wie_python() {
            let post = annahme("budget-konto");
            assert_eq!(post.senden("/api/budget", r#"{"konto": "beispiel", "budget": 30, "teilung": "monat"}"#).await, (StatusCode::OK, OK.to_owned()));
            let projekte = liste(&post);
            let eintrag = projekte.feld("projekte").and_then(|projekte| projekte.feld("beispiel")).expect("Eintrag");
            assert_eq!(crate::JsonSchreiber::ZEILE.text(eintrag), r#"{"titel": "Beispiel", "github": "a/beispiel", "budget": 30.0, "teilung": "monat"}"#);
            assert_eq!(post.senden("/api/budget", r#"{"konto": "chat", "budget": 12.5, "teilung": "woche"}"#).await.0, StatusCode::OK);
            let projekte = liste(&post);
            assert_eq!(projekte.feld("chat_budget"), Some(&JsonWert::Komma(12.5)));
            assert!(!crate::JsonSchreiber::ZEILE.text(&projekte).contains("woche"), "für den Chat gibt es keine Teilung");
            assert_eq!(post.senden("/api/budget", r#"{"konto": "chat", "budget": 9000}"#).await.0, StatusCode::OK, "der Chat zählt nicht gegen das Gesamtbudget");
            assert_eq!(post.senden("/api/budget", r#"{"konto": "beispiel", "budget": 40}"#).await.0, StatusCode::OK);
            assert!(crate::JsonSchreiber::ZEILE.text(&liste(&post)).contains(r#""budget": 40.0, "teilung": "monat""#), "ohne Teilung bleibt die alte");
            let buch = post.tagebuch();
            assert!(buch[0].contains("Budget Beispiel: 30 $ im Monat, frei im Monat") && buch[0].contains(r#""projekt": "beispiel""#), "{}", buch[0]);
            assert!(buch[1].contains("Budget Chat: 12 $ im Monat, wöchentlich geteilt") && buch[1].contains(r#""projekt": """#), "{}", buch[1]);
            assert!(buch[2].contains("Budget Chat: 9000 $ im Monat\"") && buch[3].contains("Budget Beispiel: 40 $ im Monat\""), "{buch:?}");
        }

        #[tokio::test]
        async fn budget_lehnt_jede_regel_einzeln_ab_mit_gegenprobe() {
            let post = annahme("budget-regeln");
            let falsch = |text: &str| (StatusCode::UNPROCESSABLE_ENTITY, fehler("invalid", text));
            let kein = (StatusCode::NOT_FOUND, fehler("not_found", "Dieses Projekt gibt es nicht."));
            for inhalt in [r#"{"konto": "fremd", "budget": 5}"#, r#"{"konto": "fremd", "budget": 0}"#, r#"{"budget": 5}"#, r#"{"konto": ["chat"], "budget": 5}"#] {
                assert_eq!(post.senden("/api/budget", inhalt).await, kein, "{inhalt}");
            }
            for (inhalt, soll) in [
                (r#"{"konto": "beispiel", "budget": 0}"#, "Das Budget liegt zwischen 1 und 10000 $."),
                (r#"{"konto": "beispiel", "budget": 10001}"#, "Das Budget liegt zwischen 1 und 10000 $."),
                (r#"{"konto": "chat"}"#, "Das Budget liegt zwischen 1 und 10000 $."),
                (r#"{"konto": "beispiel", "budget": 5, "teilung": "jahr"}"#, "Teilung ist tag, woche oder monat."),
                (r#"{"konto": "beispiel", "budget": 201}"#, "Im Gesamtbudget sind nur noch 200.00 $ frei."),
            ] {
                assert_eq!(post.senden("/api/budget", inhalt).await, falsch(soll), "{inhalt}");
            }
            assert!(post.tagebuch().is_empty());
            for inhalt in [r#"{"konto": "beispiel", "budget": 200}"#, r#"{"konto": "beispiel", "budget": "1", "teilung": "tag"}"#, r#"{"konto": "chat", "budget": 10000}"#] {
                assert_eq!(post.senden("/api/budget", inhalt).await.0, StatusCode::OK, "{inhalt}");
            }
        }

        #[tokio::test]
        async fn gesamtbudget_kuerzt_projekte_und_setzt_den_reset() {
            let post = annahme("budget-gesamt");
            let (status, text) = post.senden("/api/budget", r#"{"konto": "gesamt", "budget": 100, "tag": 5, "uhrzeit": "08:30"}"#).await;
            assert_eq!((status, text.as_str()), (StatusCode::OK, r#"{"ok": true, "gekuerzt": true}"#));
            let projekte = liste(&post);
            assert_eq!(projekte.feld("gesamt_budget"), Some(&JsonWert::Komma(100.0)));
            assert_eq!(crate::JsonSchreiber::ZEILE.text(projekte.feld("abrechnung").expect("Reset")), r#"{"tag": 5, "uhrzeit": "08:30"}"#);
            assert_eq!(projekte.feld("projekte").and_then(|projekte| projekte.feld("beispiel")).and_then(|eintrag| eintrag.feld("budget")), Some(&JsonWert::Komma(5.0)), "anteilig gekürzt");
            assert!(post.tagebuch()[0].contains("Gesamtbudget: 100 $ im Monat, Reset am 5. um 08:30, alle Projekte anteilig gekürzt"), "{}", post.tagebuch()[0]);
            let (_, text) = post.senden("/api/budget", r#"{"konto": "gesamt", "budget": "300", "tag": null}"#).await;
            assert_eq!(text, r#"{"ok": true, "gekuerzt": false}"#);
            assert_eq!(liste(&post).feld("gesamt_budget"), Some(&JsonWert::Komma(300.0)));
            assert!(post.tagebuch()[1].contains("Gesamtbudget: 300 $ im Monat\""), "{}", post.tagebuch()[1]);
            let reset = (StatusCode::UNPROCESSABLE_ENTITY, fehler("invalid", "Der Reset ist an einem Tag 1 bis 28 um HH:MM."));
            for inhalt in [
                r#"{"konto": "gesamt", "budget": 100, "tag": 29, "uhrzeit": "08:30"}"#,
                r#"{"konto": "gesamt", "budget": 100, "tag": 0, "uhrzeit": "08:30"}"#,
                r#"{"konto": "gesamt", "budget": 100, "tag": 5, "uhrzeit": "24:00"}"#,
                r#"{"konto": "gesamt", "budget": 100, "tag": 5, "uhrzeit": "8:30"}"#,
                r#"{"konto": "gesamt", "budget": 100, "tag": 5}"#,
                r#"{"konto": "gesamt", "budget": 100, "tag": 5.0, "uhrzeit": "08:30"}"#,
                r#"{"konto": "gesamt", "budget": 100, "tag": true, "uhrzeit": "08:30"}"#,
                r#"{"konto": "gesamt", "budget": 100, "tag": "5", "uhrzeit": "08:30"}"#,
            ] {
                assert_eq!(post.senden("/api/budget", inhalt).await, reset, "{inhalt}");
            }
            assert_eq!(liste(&post).feld("gesamt_budget"), Some(&JsonWert::Komma(300.0)), "abgelehnter Reset ändert das Gesamtbudget nicht");
            let zahl = (StatusCode::UNPROCESSABLE_ENTITY, fehler("invalid", "Das Gesamtbudget ist eine Zahl."));
            for inhalt in [r#"{"konto": "gesamt"}"#, r#"{"konto": "gesamt", "budget": "abc"}"#, r#"{"konto": "gesamt", "budget": null}"#, r#"{"konto": "gesamt", "budget": [1]}"#] {
                assert_eq!(post.senden("/api/budget", inhalt).await, zahl, "{inhalt}");
            }
            let grenze = (StatusCode::UNPROCESSABLE_ENTITY, fehler("invalid", "Das Gesamtbudget liegt zwischen 1 und 10000 $."));
            for inhalt in [r#"{"konto": "gesamt", "budget": 0}"#, r#"{"konto": "gesamt", "budget": 10000.01}"#, r#"{"konto": "gesamt", "budget": "nan"}"#] {
                assert_eq!(post.senden("/api/budget", inhalt).await, grenze, "{inhalt}");
            }
            post.datei("srv/seite/projekte.json", r#"{"projekte": {"a": {"titel": "A", "github": "x/a", "budget": 1}, "b": {"titel": "B", "github": "x/b", "budget": 1}}, "chat_budget": 10.0}"#);
            assert_eq!(post.senden("/api/budget", r#"{"konto": "gesamt", "budget": 1}"#).await, (StatusCode::UNPROCESSABLE_ENTITY, fehler("invalid", "Jedes Projekt braucht mindestens 1 $.")));
            assert_eq!(post.senden("/api/budget", r#"{"konto": "gesamt", "budget": 2}"#).await.0, StatusCode::OK, "zwei Projekte, zwei Dollar");
            assert_eq!(post.senden("/api/budget", r#"{"konto": "gesamt", "budget": 10000}"#).await.0, StatusCode::OK);
        }

        #[tokio::test]
        async fn projekt_pruefen_urteilt_ohne_netz_wo_python_ohne_netz_urteilt() {
            let werk = kurz("pruefen-ohne-netz", &[]);
            let falsch = |text: &str| (StatusCode::UNPROCESSABLE_ENTITY, fehler("invalid", text));
            for inhalt in [r#"{}"#, r#"{"art": "gibts-nicht", "wert": "x"}"#, r#"{"art": ["github-token"]}"#] {
                assert_eq!(werk.post.senden("/api/projekt/pruefen", inhalt).await, falsch("Diese Schlüsselart gibt es nicht."), "{inhalt}");
            }
            let urteil = |ok: &str, text: &str| (StatusCode::OK, format!(r#"{{"ok": {ok}, "text": "{text}"}}"#));
            assert_eq!(werk.post.senden("/api/projekt/pruefen", r#"{"art": "github-token", "wert": "kurz"}"#).await, urteil("false", "sieht nicht richtig aus (20 bis 300 Zeichen, ohne Leerzeichen)"));
            assert_eq!(
                werk.post.senden("/api/projekt/pruefen", &format!(r#"{{"art": "crates-token", "wert": "cio{TOKEN_NEU}"}}"#)).await,
                urteil("null", "Format stimmt, crates.io prüft ihn beim ersten Veröffentlichen")
            );
            assert_eq!(werk.post.senden("/api/projekt/pruefen", &format!(r#"{{"art": "crates-token", "wert": "{TOKEN_NEU}"}}"#)).await, urteil("false", "ein crates.io-Token beginnt mit cio"));
            for repo in ["kein-repo", "a/b/c", "a/", "/b", "a b/c"] {
                let inhalt = format!(r#"{{"art": "github-token", "wert": "{TOKEN_NEU}", "github": "{repo}"}}"#);
                assert_eq!(werk.post.senden("/api/projekt/pruefen", &inhalt).await, urteil("false", KEIN_REPO), "{repo}");
            }
            assert!(werk.netz.gesuche().is_empty(), "bis hierher kein Netzaufruf");
        }

        #[tokio::test]
        async fn projekt_pruefen_fragt_github_anthropic_und_console_wie_python() {
            let werk = dienstwerk(
                "pruefen-netz",
                &[],
                vec![gesuch_netz(200, r#"{"login": "meister"}"#), gesuch_netz(401, ""), gesuch_netz(200, "{}"), gesuch_netz(401, "{}"), gesuch_netz(200, "{}"), gesuch_netz(403, "{}")],
                Duration::from_millis(600),
            );
            let urteil = |ok: &str, text: &str| (StatusCode::OK, format!(r#"{{"ok": {ok}, "text": "{text}"}}"#));
            let senden = |art: &str| format!(r#"{{"art": "{art}", "wert": "  {TOKEN_NEU}  "}}"#);
            assert_eq!(werk.post.senden("/api/projekt/pruefen", &senden("github-token")).await, urteil("true", "funktioniert für meister"));
            assert_eq!(werk.post.senden("/api/projekt/pruefen", &senden("github-token")).await, urteil("false", "GitHub lehnt ab"));
            assert_eq!(werk.post.senden("/api/projekt/pruefen", &senden("anthropic-key")).await, urteil("true", "funktioniert"));
            assert_eq!(werk.post.senden("/api/projekt/pruefen", &senden("anthropic-key")).await, urteil("false", "Anthropic lehnt ab (Code 401)"));
            assert_eq!(werk.post.senden("/api/projekt/pruefen", &senden("admin-key")).await, urteil("true", "funktioniert, darf Kosten lesen"));
            assert_eq!(werk.post.senden("/api/projekt/pruefen", &senden("admin-key")).await, urteil("false", "Console lehnt ab (Code 403)"));
            let gesuche = werk.netz.gesuche();
            let adressen: Vec<&str> = gesuche.iter().map(|gesuch| gesuch.adresse.as_str()).collect();
            assert_eq!(
                adressen,
                [
                    "https://api.github.com/user",
                    "https://api.github.com/user",
                    "https://api.anthropic.com/v1/models?limit=1",
                    "https://api.anthropic.com/v1/models?limit=1",
                    "https://api.anthropic.com/v1/organizations/api_keys?limit=1",
                    "https://api.anthropic.com/v1/organizations/api_keys?limit=1"
                ]
            );
            assert_eq!(gesuche[0].kopfwert("Authorization"), Some(format!("Bearer {TOKEN_NEU}").as_str()));
            assert_eq!(gesuche[2].kopfwert("x-api-key"), Some(TOKEN_NEU));
        }

        fn manifest(text: &str) -> String {
            crate::Secret::base64(text.as_bytes())
        }

        #[tokio::test]
        async fn projekt_pruefen_liest_pakete_aus_dem_repo_mit_gegenprobe() {
            let wurzel = manifest("[package]\nname = \"neu\"\n[workspace]\nmembers = [\"kern\", \"tools/*\", \"bad name\"]\n");
            let kern = manifest("[package]\nname = \"neu-kern\"\n");
            let werk = dienstwerk(
                "pruefen-pakete",
                &[],
                vec![
                    gesuch_netz(200, r#"{"login": "meister"}"#),
                    gesuch_netz(200, "{}"),
                    gesuch_netz(200, &format!(r#"{{"content": "{}\n"}}"#, wurzel)),
                    gesuch_netz(200, &format!(r#"{{"content": "{kern}"}}"#)),
                    gesuch_netz(200, r#"{"crate": {"max_version": "1.2.3", "downloads": 5, "updated_at": "z"}}"#),
                    gesuch_netz(404, "{}"),
                ],
                Duration::from_millis(600),
            );
            let inhalt = format!(r#"{{"art": "github-token", "wert": "{TOKEN_NEU}", "github": " meister/neu "}}"#);
            let (status, text) = werk.post.senden("/api/projekt/pruefen", &inhalt).await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(text, r#"{"ok": true, "text": "funktioniert, darf schreiben", "pakete": [{"name": "neu", "version": "1.2.3"}, {"name": "neu-kern", "version": ""}]}"#);
            let adressen: Vec<String> = werk.netz.gesuche().iter().map(|gesuch| gesuch.adresse.clone()).collect();
            assert_eq!(
                adressen,
                [
                    "https://api.github.com/user",
                    "https://github.com/meister/neu.git/info/refs?service=git-receive-pack",
                    "https://api.github.com/repos/meister/neu/contents/Cargo.toml",
                    "https://api.github.com/repos/meister/neu/contents/kern/Cargo.toml",
                    "https://crates.io/api/v1/crates/neu",
                    "https://crates.io/api/v1/crates/neu-kern"
                ]
            );
            let gesuche = werk.netz.gesuche();
            let anmeldung = format!("Basic {}", crate::Secret::base64(format!("x-access-token:{TOKEN_NEU}").as_bytes()));
            assert_eq!(gesuche[1].kopfwert("Authorization"), Some(anmeldung.as_str()));
            let ohne = dienstwerk(
                "pruefen-ohne-manifest",
                &[],
                vec![gesuch_netz(200, r#"{"login": "meister"}"#), gesuch_netz(200, "{}"), gesuch_netz(404, r#"{"message": "Not Found"}"#)],
                Duration::from_millis(600),
            );
            let (status, text) = ohne.post.senden("/api/projekt/pruefen", &inhalt).await;
            assert_eq!((status, text.as_str()), (StatusCode::OK, r#"{"ok": true, "text": "funktioniert, darf schreiben, aber keine Cargo.toml im Repo gefunden", "pakete": []}"#));
            let kaputt = dienstwerk(
                "pruefen-kaputtes-manifest",
                &[],
                vec![gesuch_netz(200, r#"{"login": "meister"}"#), gesuch_netz(200, "{}"), gesuch_netz(200, r#"{"content": "!!kein base64"}"#)],
                Duration::from_millis(600),
            );
            assert!(kaputt.post.senden("/api/projekt/pruefen", &inhalt).await.1.contains("aber keine Cargo.toml im Repo gefunden"));
        }

        #[tokio::test]
        async fn projekt_pruefen_meldet_abgelehnten_token_und_fehlendes_schreibrecht() {
            let werk = dienstwerk("pruefen-recht", &[], vec![gesuch_netz(401, ""), gesuch_netz(200, r#"{"login": "meister"}"#), gesuch_netz(403, "")], Duration::from_millis(600));
            let inhalt = format!(r#"{{"art": "github-token", "wert": "{TOKEN_NEU}", "github": "meister/neu"}}"#);
            let abgelehnt = werk.post.senden("/api/projekt/pruefen", &inhalt).await;
            assert_eq!(abgelehnt, (StatusCode::OK, r#"{"ok": false, "text": "GitHub lehnt den Token ab"}"#.to_owned()));
            let schreiben = werk.post.senden("/api/projekt/pruefen", &inhalt).await;
            assert_eq!(
                schreiben,
                (StatusCode::OK, r#"{"ok": false, "text": "angemeldet, darf aber nicht in meister/neu schreiben: im Token das Repo freigeben und Contents auf Read and write stellen"}"#.to_owned())
            );
            assert_eq!(werk.netz.gesuche().len(), 3, "ohne Schreibrecht keine Paketsuche");
        }

        #[tokio::test]
        async fn projekt_pruefen_ohne_wert_wirft_nachpruefbrief_und_wartet_auf_den_tresor() {
            let werk = dienstwerk("nachpruefen", &[], Vec::new(), Duration::from_secs(5));
            let wurzel = werk.post.wurzel.clone();
            let helfer = std::thread::spawn(move || {
                let briefe = wurzel.join("srv/auftrag/schluessel");
                for _ in 0..200 {
                    if fs::read_dir(&briefe).is_ok_and(|mut eintraege| eintraege.next().is_some()) {
                        fs::write(wurzel.join("srv/auftrag/tresor.json"), r#"{"beispiel:github-token": {"zeit": 2000000.0, "ok": true, "pruefung": "funktioniert, darf schreiben", "hinweis": ""}}"#)
                            .expect("Stand");
                        return;
                    }
                    std::thread::sleep(Duration::from_millis(20));
                }
            });
            werk.post.datei("srv/auftrag/tresor.json", r#"{"beispiel:github-token": {"zeit": 1.0, "ok": false, "pruefung": "alt", "hinweis": ""}}"#);
            let (status, text) = werk.post.senden("/api/projekt/pruefen", r#"{"art": "github-token", "projekt": "beispiel"}"#).await;
            helfer.join().expect("Helfer");
            assert_eq!((status, text.as_str()), (StatusCode::OK, r#"{"ok": true, "text": "gespeicherter Schlüssel: funktioniert, darf schreiben"}"#));
            assert_eq!(werk.post.briefe("srv/auftrag/schluessel"), vec![r#"{"projekt": "beispiel", "art": "github-token", "nachpruefen": true}"#]);
            assert!(werk.netz.gesuche().is_empty(), "das Nachprüfen macht der Tresor, nicht die Seite");
        }

        #[tokio::test]
        async fn nachpruefen_gibt_nach_der_frist_auf_und_lehnt_falsche_plaetze_ab() {
            let werk = kurz("nachpruefen-frist", &[]);
            let (status, text) = werk.post.senden("/api/projekt/pruefen", r#"{"art": "github-token", "projekt": "beispiel", "wert": "  "}"#).await;
            assert_eq!((status, text.as_str()), (StatusCode::OK, r#"{"ok": false, "text": "Der Tresor hat nicht rechtzeitig geantwortet. Bitte gleich noch einmal testen."}"#));
            assert_eq!(werk.post.briefe("srv/auftrag/schluessel").len(), 1, "der Brief liegt trotzdem im Kasten");
            werk.post.datei("srv/auftrag/tresor.json", r#"{"beispiel:github-token": {"zeit": 1.0, "ok": null, "pruefung": "alt"}}"#);
            assert_eq!(werk.post.senden("/api/projekt/pruefen", r#"{"art": "github-token", "projekt": "beispiel"}"#).await.0, StatusCode::OK);
            let platz = (StatusCode::UNPROCESSABLE_ENTITY, fehler("invalid", "Diesen Platz gibt es nicht."));
            for inhalt in [r#"{"art": "github-token", "projekt": "fremd"}"#, r#"{"art": "admin-key", "projekt": "beispiel"}"#] {
                assert_eq!(werk.post.senden("/api/projekt/pruefen", inhalt).await, platz, "{inhalt}");
            }
            assert_eq!(werk.post.briefe("srv/auftrag/schluessel").len(), 2, "abgelehnte Plätze werfen keinen Brief");
            let allgemein = werk.post.senden("/api/projekt/pruefen", r#"{"art": "admin-key"}"#).await;
            assert_eq!(allgemein.0, StatusCode::OK);
            assert_eq!(werk.post.briefe("srv/auftrag/schluessel").len(), 3);
        }

        #[test]
        fn kein_schluessel_steht_im_protokoll_mit_gegenprobe() {
            let geheim = "Geheim-Protokoll-0123456789-abcdefghij";
            let wurzel = crate::fundament::tests::ordner("protokoll-schluessel");
            for ordner in ["srv/auftrag/wunsch", "srv/auftrag/schluessel", "srv/seite", "srv/pruef/strecke"] {
                fs::create_dir_all(wurzel.join(ordner)).expect("Ordner");
            }
            fs::write(wurzel.join("srv/seite/projekte.json"), PROJEKTE).expect("Projekte");
            let buch = wurzel.join("srv/seite/tagebuch.jsonl");
            let (ki, netz) = (Arc::new(Kiattrappe::mit(&[])), Arc::new(Netzattrappe::mit(vec![gesuch_netz(200, r#"{"login": "meister"}"#), gesuch_netz(200, "{}"), gesuch_netz(404, "{}")])));
            let annahme =
                Annahme::mit(wurzel.clone(), Tagebuch { ziel: Some(buch.clone()), quellen: vec![buch] }, || 1_000_000.0).mit_diensten(dienste_fuer(&wurzel, &ki, &netz, Duration::from_millis(200)));
            let (_, davor) = mitschreiben(|| Annahme::log("probe", &[("ergebnis", geheim)]));
            assert!(davor.contains(geheim), "Gegenprobe: was nie verborgen wurde, steht im Protokoll");
            let wert = |art: &str| {
                JsonLeser::lesen(
                    format!(r#"{{"projekt": "beispiel", "art": "{art}", "wert": "{geheim}", "github": "meister/neu", "titel": "Neu", "budget": 5, "schluessel": {{"github-token": "{geheim}"}}}}"#)
                        .as_bytes(),
                )
                .expect("JSON")
            };
            let (ergebnisse, protokoll) = mitschreiben(|| {
                ["tresor.hineinlegen", "projekt.pruefen", "projekt.anlegen", "projekt.aendern"]
                    .iter()
                    .map(|befehl| annahme.ausfuehren(befehl, &wert("github-token")).map(|(status, _, _, _)| status))
                    .collect::<Vec<_>>()
            });
            assert_eq!(ergebnisse.iter().map(|ergebnis| ergebnis.as_ref().map_err(String::as_str)).collect::<Vec<_>>().len(), 4);
            assert!(protokoll.contains("Gesuch anfrage") && protokoll.contains("Annahme pakete"), "es wurde wirklich mitgeschrieben: {protokoll}");
            assert!(!protokoll.contains(geheim), "kein Schlüssel im Protokoll: {protokoll}");
            assert!(!protokoll.contains(&crate::Secret::base64(format!("x-access-token:{geheim}").as_bytes())), "auch nicht in der Anmeldung für Git");
            let (_, danach) = mitschreiben(|| Annahme::log("probe", &[("ergebnis", geheim)]));
            assert!(!danach.contains(geheim), "die Routen haben den Schlüssel zum Verbergen vorgemerkt");
            fs::remove_dir_all(&wurzel).expect("aufräumen");
        }

        #[tokio::test]
        async fn fehlender_briefkasten_gibt_500_im_fehlerformat_ohne_tagebuchzeile() {
            let post = annahme("briefkasten-fehlt");
            fs::remove_dir_all(post.ordner("srv/auftrag/wunsch")).expect("löschen");
            let (status, text) = post.senden("/api/moment", r#"{"projekt": "beispiel"}"#).await;
            assert_eq!((status, text), (StatusCode::INTERNAL_SERVER_ERROR, fehler("server", "Das hat nicht geklappt. Details im Protokoll.")));
            assert!(post.tagebuch().is_empty());
            fs::create_dir_all(post.ordner("srv/auftrag/wunsch")).expect("anlegen");
            assert_eq!(post.senden("/api/moment", r#"{"projekt": "beispiel"}"#).await.0, StatusCode::OK);
        }

        #[tokio::test]
        async fn ohne_annahme_bleibt_post_nicht_angeschlossen() {
            let (router, _, _) = router("post-ohne-annahme");
            let antwort = router
                .oneshot(
                    Request::builder()
                        .method(Method::POST)
                        .uri("/api/moment")
                        .header("origin", HERKUNFT)
                        .header("content-type", "application/json")
                        .header("content-length", "2")
                        .body(Body::from("{}"))
                        .expect("Anfrage"),
                )
                .await
                .expect("Antwort");
            assert_eq!(antwort.status(), StatusCode::NOT_IMPLEMENTED);
        }

        #[test]
        fn befehle_der_seite_haben_dieselben_pfade_und_namen_wie_python() {
            let python = fs::read_to_string(crate::fundament::tests::Quelle::wurzel().join("strecke/strecke.py")).expect("strecke.py");
            let anfang = python.find("self.routen = {").expect("Routentafel");
            let tafel = &python[anfang..anfang + python[anfang..].find("        }\n").expect("Ende")];
            for (pfad, befehl) in Annahme::BEFEHLE {
                assert!(tafel.contains(&format!("\"{pfad}\": (\"{befehl}\", ")), "{pfad} {befehl} weicht von strecke.py ab");
                assert!(Command::named(befehl), "{befehl}");
            }
            assert_eq!(tafel.matches("\"/api/").count(), Annahme::BEFEHLE.len(), "jede Route der Python-Seite ist ein Befehl");
            for (stelle, (pfad, befehl)) in Annahme::BEFEHLE.iter().enumerate() {
                assert!(Annahme::BEFEHLE.iter().skip(stelle + 1).all(|(anderer, name)| anderer != pfad && name != befehl), "{pfad} doppelt");
            }
        }

        #[test]
        fn herkunft_und_annahme_haben_ihre_regeln_je_einmal_gebrochen_und_erfuellt() {
            let gut = Herkunft::aus(Einstellungen::standard());
            assert!(gut.broken().is_empty());
            assert_eq!((gut.herkunft.as_str(), gut.tower.as_slice()), ("https://127.0.0.1", &["127.0.0.1".to_owned(), "::1".to_owned(), "127.0.0.1".to_owned()][..]));
            let kaputt = Herkunft { tower: vec!["127.0.0.1".into()], herkunft: "http://x".into(), oeffentlich: None, einstellungen: Einstellungen::standard() };
            assert_eq!(kaputt.broken(), vec!["Die Herkunft ist eine https-Adresse", "Die Tower-Adressen enthalten die eigene Adresse"]);
            let leer = Herkunft { herkunft: "https://".into(), ..Herkunft::aus(Einstellungen::standard()) };
            assert_eq!(leer.broken(), vec!["Die Herkunft ist eine https-Adresse"]);
            let (seite, zertifikate) = aufbauen("annahme-regeln");
            let buch = Tagebuch { ziel: None, quellen: Vec::new() };
            let ordner = seite.parent().expect("Wurzel").to_path_buf();
            assert!(Annahme::mit(ordner.clone(), buch.clone(), || 0.0).broken().is_empty());
            let fehlt = Annahme::mit(ordner.join("gibtsnicht"), buch.clone(), || 0.0);
            assert_eq!(fehlt.broken(), vec!["Die Wurzel der Annahme ist ein Ordner"]);
            let seite_gut = Seite::neu(seite.clone(), zertifikate.clone()).mit_annahme(Herkunft::aus(Einstellungen::standard()), Annahme::mit(ordner, buch.clone(), || 0.0));
            assert!(seite_gut.broken().is_empty());
            let seite_kaputt = Seite::neu(seite, zertifikate).mit_annahme(Herkunft::aus(Einstellungen::standard()), fehlt);
            assert_eq!(seite_kaputt.broken(), vec!["Die Herkunftsprüfung, die Annahme und die Registrierung sind gültig"]);
        }

        #[test]
        fn laenge_wird_wie_in_python_gelesen() {
            let mut kopf = HeaderMap::new();
            assert_eq!(Herkunft::laenge(&kopf), 0);
            for (roh, soll) in [("0", 0), ("42", 42), (" 42 ", 42), ("131072", 131_072), ("", 0), ("abc", -1), ("-3", -3), ("4x", -1), ("99999999999999999999999", -1)] {
                kopf.insert("content-length", roh.parse().expect("Kopf"));
                assert_eq!(Herkunft::laenge(&kopf), soll, "{roh:?}");
            }
        }

        #[test]
        fn seite_hat_zwei_regeln_je_einmal_gebrochen_und_erfuellt() {
            let (seite, zertifikate) = aufbauen("server-regeln");
            assert!(Seite::neu(seite.clone(), zertifikate.clone()).broken().is_empty());
            fs::remove_file(seite.join("index.html")).expect("löschen");
            assert_eq!(Seite::neu(seite.clone(), zertifikate.clone()).broken(), vec!["Der Seitenordner enthält index.html"]);
            let fehlt = seite.join("gibtsnicht");
            assert_eq!(Seite::neu(fehlt, zertifikate).broken(), vec!["Der Seitenordner ist ein Ordner", "Der Seitenordner enthält index.html"]);
        }

        #[test]
        fn ungueltige_seite_startet_nicht() {
            let laufzeit = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("Laufzeit");
            let (seite, zertifikate) = aufbauen("server-start");
            let fehlt = seite.join("gibtsnicht");
            let fehler =
                laufzeit.block_on(Bedienung::starten("127.0.0.1:0", Seite::neu(fehlt, zertifikate.clone()), Zertifikat::mit(zertifikate.clone(), "127.0.0.1", Prozesse))).expect_err("muss scheitern");
            assert!(fehler.starts_with("Seite ungültig: Der Seitenordner ist ein Ordner"), "{fehler}");
            let fehler = laufzeit
                .block_on(Bedienung::starten("127.0.0.1:0", Seite::neu(seite.clone(), zertifikate.clone()), Zertifikat::mit(zertifikate.clone(), "kein-ip", Prozesse)))
                .expect_err("muss scheitern");
            assert_eq!(fehler, "Zertifikat ungültig: Die Adresse des Zertifikats ist eine IP-Adresse.");
            let fehler = laufzeit
                .block_on(Bedienung::starten("127.0.0.1:0", Seite::neu(seite.clone(), zertifikate.clone()), Zertifikat::mit(zertifikate.clone(), "127.0.0.1", Prozesse)))
                .expect_err("ohne Zertifikat");
            assert!(fehler.starts_with("Zertifikat nicht ladbar:"), "{fehler}");
            let belegt = std::net::TcpListener::bind("127.0.0.1:0").expect("Port");
            let adresse = belegt.local_addr().expect("Adresse").to_string();
            let fehler = laufzeit.block_on(Bedienung::starten(&adresse, Seite::neu(seite, zertifikate.clone()), Zertifikat::mit(zertifikate, "127.0.0.1", Prozesse))).expect_err("Port belegt");
            assert!(fehler.starts_with("Adresse nicht verfügbar"), "{fehler}");
        }

        type Folge = std::sync::Arc<std::sync::Mutex<Vec<Result<String, String>>>>;

        fn attrappe(werte: Vec<Result<&str, &str>>) -> (Messer, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
            let zaehler = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let folge: Folge = std::sync::Arc::new(std::sync::Mutex::new(werte.into_iter().map(|wert| wert.map(String::from).map_err(String::from)).collect()));
            let mitzaehlen = zaehler.clone();
            let messer: Messer = std::sync::Arc::new(move || {
                let nr = mitzaehlen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let folge = folge.lock().expect("Folge");
                folge.get(nr).or(folge.last()).cloned().unwrap_or_else(|| Err("leer".into()))
            });
            (messer, zaehler)
        }

        fn zeit(ms: u64) -> std::time::Duration {
            std::time::Duration::from_millis(ms)
        }

        fn gemessen(zaehler: &std::sync::atomic::AtomicUsize) -> usize {
            zaehler.load(std::sync::atomic::Ordering::SeqCst)
        }

        #[tokio::test]
        async fn puls_meldet_jede_aenderung_mit_neuem_stand_und_sonst_nichts() {
            let (messer, zaehler) = attrappe(vec![Ok("a"), Ok("a"), Ok("b")]);
            let puls = Puls::mit_zeiten(messer, zeit(10), zeit(2000), 4);
            let hoerer = puls.anmelden().expect("Platz");
            assert_eq!(puls.warten(None).await, 1);
            assert_eq!(puls.warten(Some(1)).await, 2);
            assert!(gemessen(&zaehler) >= 3);
            drop(hoerer);
        }

        #[tokio::test]
        async fn puls_schickt_nach_dem_herzschlag_den_alten_stand_zurueck() {
            let (messer, _) = attrappe(vec![Ok("gleich")]);
            let puls = Puls::mit_zeiten(messer, zeit(10), zeit(150), 4);
            let _hoerer = puls.anmelden().expect("Platz");
            assert_eq!(puls.warten(None).await, 1);
            let beginn = std::time::Instant::now();
            assert_eq!(puls.warten(Some(1)).await, 1);
            assert!(beginn.elapsed() >= zeit(140), "Herzschlag zu früh: {:?}", beginn.elapsed());
            assert!(beginn.elapsed() < zeit(1500), "Herzschlag zu spät: {:?}", beginn.elapsed());
        }

        #[tokio::test]
        async fn puls_laesst_nur_die_grenze_an_hoerern_zu_und_gibt_plaetze_frei() {
            let (messer, _) = attrappe(vec![Ok("a")]);
            let puls = Puls::mit_zeiten(messer, zeit(10), zeit(1000), 2);
            let eins = puls.anmelden().expect("erster");
            let _zwei = puls.anmelden().expect("zweiter");
            assert!(puls.anmelden().is_none());
            drop(eins);
            assert!(puls.anmelden().is_some());
            assert_eq!(Puls::GRENZE, 16);
            assert_eq!(Puls::TAKT, std::time::Duration::from_secs(2));
            assert_eq!(Puls::HERZSCHLAG, std::time::Duration::from_secs(20));
        }

        #[tokio::test]
        async fn puls_misst_nie_ohne_hoerer_und_hoert_nach_dem_abmelden_auf() {
            let (messer, zaehler) = attrappe(vec![Ok("a"), Ok("b"), Ok("c")]);
            let puls = Puls::mit_zeiten(messer, zeit(10), zeit(1000), 2);
            tokio::time::sleep(zeit(60)).await;
            assert_eq!(gemessen(&zaehler), 0);
            let hoerer = puls.anmelden().expect("Platz");
            assert_eq!(puls.warten(None).await, 1);
            drop(hoerer);
            tokio::time::sleep(zeit(80)).await;
            let danach = gemessen(&zaehler);
            tokio::time::sleep(zeit(120)).await;
            assert_eq!(gemessen(&zaehler), danach, "Puls misst ohne Hörer weiter");
            assert!(!puls.sperre().schlaegt);
            let _neu = puls.anmelden().expect("Platz");
            assert!(puls.warten(None).await >= 1);
            tokio::time::sleep(zeit(80)).await;
            assert!(gemessen(&zaehler) > danach, "Puls startet nicht neu");
        }

        #[tokio::test]
        async fn puls_uebersteht_fehlschlag_und_panik_beim_messen() {
            let (messer, zaehler) = attrappe(vec![Err("kaputt"), Ok("a")]);
            let puls = Puls::mit_zeiten(messer, zeit(10), zeit(1000), 2);
            let _hoerer = puls.anmelden().expect("Platz");
            assert_eq!(puls.warten(None).await, 1);
            assert!(gemessen(&zaehler) >= 2);
            let drei = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let zaehlt = drei.clone();
            let panikmessen: Messer = std::sync::Arc::new(move || {
                if zaehlt.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
                    panic!("Absicht im Test");
                }
                Ok("danach".into())
            });
            let puls = Puls::mit_zeiten(panikmessen, zeit(10), zeit(1000), 2);
            let _hoerer = puls.anmelden().expect("Platz");
            assert_eq!(puls.warten(None).await, 1);
            assert!(gemessen(&drei) >= 2);
        }

        #[test]
        fn puls_hat_drei_regeln_je_gebrochen_und_erfuellt() {
            let (messer, _) = attrappe(vec![Ok("a")]);
            assert!(Puls::mit_zeiten(messer.clone(), zeit(10), zeit(20), 1).broken().is_empty());
            assert_eq!(Puls::mit_zeiten(messer.clone(), zeit(0), zeit(20), 1).broken(), vec!["Der Takt ist nicht null"]);
            assert_eq!(Puls::mit_zeiten(messer.clone(), zeit(30), zeit(20), 1).broken(), vec!["Der Herzschlag ist nicht kürzer als der Takt"]);
            assert_eq!(Puls::mit_zeiten(messer, zeit(10), zeit(20), 0).broken(), vec!["Mindestens ein Hörer ist zugelassen"]);
        }

        #[test]
        fn fingerabdruck_ignoriert_stand_kuerzt_dienste_und_arbeiten_und_sortiert_schluessel() {
            let lesen = |text: &str| crate::JsonLeser::lesen(text.as_bytes()).expect("JSON");
            let basis = lesen(r#"{"stand":"10:00","tower":{"laeuft":"1 h","dienste":[{"name":"a","ok":true}]},"ki":{"arbeitet_gerade":[{"was":"bauen","seit":"1"}],"zustand":"ok"},"b":1,"a":2}"#);
            let abdruck = Puls::abdruck(&basis);
            assert_eq!(abdruck.len(), 64);
            let anders_geordnet =
                lesen(r#"{"a":2,"b":1,"ki":{"zustand":"ok","arbeitet_gerade":[{"seit":"2","was":"bauen"}]},"tower":{"dienste":[{"ok":true,"name":"a"}],"laeuft":"2 h"},"stand":"10:05"}"#);
            assert_eq!(Puls::abdruck(&anders_geordnet), abdruck);
            let neue_arbeit = lesen(r#"{"stand":"10:00","tower":{"dienste":[{"name":"a","ok":true}]},"ki":{"arbeitet_gerade":[{"was":"prüfen"}],"zustand":"ok"},"b":1,"a":2}"#);
            assert_ne!(Puls::abdruck(&neue_arbeit), abdruck);
            let neuer_dienst = lesen(r#"{"stand":"10:00","tower":{"dienste":[{"name":"a","ok":false}]},"ki":{"arbeitet_gerade":[{"was":"bauen"}],"zustand":"ok"},"b":1,"a":2}"#);
            assert_ne!(Puls::abdruck(&neuer_dienst), abdruck);
            let tagebuch = lesen(r#"{"stand":"10:00","tower":{"dienste":[{"name":"a","ok":true}]},"ki":{"arbeitet_gerade":[{"was":"bauen"}],"zustand":"ok"},"b":2,"a":2}"#);
            assert_ne!(Puls::abdruck(&tagebuch), abdruck);
            assert_eq!(Puls::abdruck(&lesen("[1]")).len(), 64);
        }

        async fn naechstes(koerper: &mut Body) -> String {
            let rahmen = tokio::time::timeout(zeit(5000), koerper.frame()).await.expect("Frist").expect("Ende").expect("Rahmen");
            String::from_utf8(rahmen.into_data().expect("Daten").to_vec()).expect("UTF-8")
        }

        fn live_router(name: &str) -> Router {
            let (seite, zertifikate) = aufbauen(name);
            let lage = crate::JsonLeser::lesen(br#"{"stand":"1","tower":{"dienste":[]},"ki":{"arbeitet_gerade":[]}}"#).expect("JSON");
            Bedienung::router(Seite::neu(seite, zertifikate).mit_lage(std::sync::Arc::new(move || Ok(lage.clone()))))
        }

        async fn live(router: &Router) -> axum::response::Response {
            router.clone().oneshot(Request::builder().method(Method::GET).uri("/api/live").body(Body::empty()).expect("Anfrage")).await.expect("Antwort")
        }

        #[tokio::test]
        async fn live_kanal_liefert_koepfe_retry_und_erstes_ereignis() {
            let router = live_router("server-live");
            let antwort = live(&router).await;
            assert_eq!(antwort.status(), StatusCode::OK);
            let kopf = antwort.headers().clone();
            assert_eq!(wert(&kopf, "content-type"), "text/event-stream");
            assert_eq!(wert(&kopf, "cache-control"), "no-store");
            assert!(kopf.get("content-length").is_none());
            sicherheitskoepfe(&kopf);
            let mut koerper = antwort.into_body();
            assert_eq!(naechstes(&mut koerper).await, "retry: 3000\n\n");
            assert_eq!(naechstes(&mut koerper).await, "event: neu\ndata: 1\n\n");
            let (status, _, _) = holen(&router, Method::HEAD, "/api/live").await;
            assert_eq!(status, StatusCode::NOT_FOUND);
        }

        #[tokio::test]
        async fn live_kanal_laesst_sechzehn_hoerer_zu_und_weist_den_siebzehnten_ab() {
            let router = live_router("server-live-grenze");
            let mut offen = Vec::new();
            for nr in 0..16 {
                let antwort = live(&router).await;
                assert_eq!(antwort.status(), StatusCode::OK, "Hörer {nr}");
                offen.push(antwort);
            }
            let abgewiesen = live(&router).await;
            assert_eq!(abgewiesen.status(), StatusCode::SERVICE_UNAVAILABLE);
            let kopf = abgewiesen.headers().clone();
            assert_eq!(wert(&kopf, "content-type"), "application/json; charset=utf-8");
            assert_eq!(wert(&kopf, "cache-control"), "no-store");
            sicherheitskoepfe(&kopf);
            let text = String::from_utf8(abgewiesen.into_body().collect().await.expect("Körper").to_bytes().to_vec()).expect("UTF-8");
            assert_eq!(text, r#"{"error": {"code": "busy", "message": "Zu viele Live-Verbindungen."}}"#);
            offen.pop();
            tokio::task::yield_now().await;
            assert_eq!(live(&router).await.status(), StatusCode::OK);
        }

        #[test]
        fn befehl_seite_steht_im_register_und_nimmt_keine_argumente() {
            assert!(Werft::suchen("seite").is_some());
            let fehler = SeiteBefehl::run(&["x".into()], &mut Vec::new()).expect_err("Argument");
            assert_eq!(fehler, "Aufruf: werft seite");
            assert!(Werft.broken().is_empty());
        }

        #[test]
        fn neues_zertifikat_der_seite_steht_im_tagebuch_wie_in_python() {
            let (wurzel, tls) = {
                let (seite, tls) = aufbauen("server-zertifikat-tagebuch");
                (seite.parent().expect("Wurzel").to_path_buf(), tls)
            };
            fs::create_dir_all(wurzel.join("srv/seite")).expect("Heim");
            let ort = |heim: &str| Ort::aus(Some(heim.into()), None, PathBuf::from("/x")).expect("Ort").mit_wurzel(Some(wurzel.clone().into_os_string()));
            let buch = wurzel.join("srv/seite/tagebuch.jsonl");
            let zertifikat = Zertifikat::mit(tls.clone(), "127.0.0.1", Prozesse);
            SeiteBefehl::zertifikat_pruefen(&ort("/srv/seite"), &zertifikat).expect("erneuern");
            let text = fs::read_to_string(&buch).expect("Tagebuch");
            assert_eq!(text.lines().count(), 1, "{text}");
            assert!(text.contains(r#""art": "system""#) && text.contains(r#""text": "Zertifikat der Seite erneuert""#), "{text}");
            SeiteBefehl::zertifikat_pruefen(&ort("/srv/seite"), &zertifikat).expect("gültig");
            assert_eq!(fs::read_to_string(&buch).expect("Tagebuch"), text, "Gegenprobe: ein gültiges Zertifikat schreibt nichts");
            fs::remove_file(tls.join("server.crt")).expect("löschen");
            SeiteBefehl::zertifikat_pruefen(&ort("/srv/fremd"), &zertifikat).expect("ohne Tagebuch");
            assert_eq!(fs::read_to_string(&buch).expect("Tagebuch"), text, "Gegenprobe: ohne Tagebuch des Heims bleibt die Datei unberührt");
            fs::remove_dir_all(&wurzel).expect("aufräumen");
        }

        #[test]
        fn jede_anfrage_wird_mit_adresse_methode_pfad_status_und_dauer_protokolliert() {
            let laufzeit = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("Laufzeit");
            let (router, _, _) = router("server-protokoll");
            let adresse: SocketAddr = "10.1.2.3:5555".parse().expect("Adresse");
            let ((), text) = crate::fundament::tests::fundament::mitschreiben(|| {
                laufzeit.block_on(async {
                    let mut mit = Request::builder().method(Method::GET).uri("/app.js?geheim=1").body(Body::empty()).expect("Anfrage");
                    mit.extensions_mut().insert(ConnectInfo(adresse));
                    router.clone().oneshot(mit).await.expect("Antwort");
                    let ohne = Request::builder().method(Method::HEAD).uri("/api/x").body(Body::empty()).expect("Anfrage");
                    router.clone().oneshot(ohne).await.expect("Antwort");
                });
            });
            let zeilen: Vec<&str> = text.lines().filter(|zeile| zeile.contains("quelle=Seitenanfrage")).collect();
            assert_eq!(zeilen.len(), 2, "{text}");
            assert_eq!(text.lines().filter(|zeile| zeile.contains("quelle=Client")).count(), 2, "{text}");
            for teil in ["quelle=Seitenanfrage", "was=GET", "wo=/app.js", "ergebnis=200", "dauer=", " ms", "mehr=adresse=10.1.2.3"] {
                assert!(zeilen[0].contains(teil), "{teil} fehlt in {}", zeilen[0]);
            }
            for teil in ["was=HEAD", "wo=/api/x", "ergebnis=404", "mehr=adresse=unbekannt"] {
                assert!(zeilen[1].contains(teil), "{teil} fehlt in {}", zeilen[1]);
            }
            assert!(!text.contains("geheim"), "Anfragetext gehört nicht ins Protokoll: {text}");
        }

        fn roh(adresse: SocketAddr, methode: &str, pfad: &str) -> (String, Vec<u8>) {
            let mut verbindung = TcpStream::connect(adresse).expect("verbinden");
            write!(verbindung, "{methode} {pfad} HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n").expect("senden");
            let mut alles = Vec::new();
            verbindung.read_to_end(&mut alles).expect("lesen");
            let trenner = alles.windows(4).position(|fenster| fenster == b"\r\n\r\n").expect("Kopfende");
            (String::from_utf8_lossy(&alles[..trenner]).to_lowercase(), alles[trenner + 4..].to_vec())
        }

        fn lesen(verbindung: &mut TcpStream, anfrage: &str, laenge: usize) -> (String, Vec<u8>) {
            verbindung.write_all(anfrage.as_bytes()).expect("senden");
            let mut alles = Vec::new();
            let mut stueck = [0u8; 4096];
            while !alles.windows(4).any(|fenster| fenster == b"\r\n\r\n") {
                let gelesen = verbindung.read(&mut stueck).expect("Antwort innerhalb von 5 Sekunden");
                assert!(gelesen > 0, "Verbindung zu früh geschlossen");
                alles.extend_from_slice(&stueck[..gelesen]);
            }
            let trenner = alles.windows(4).position(|fenster| fenster == b"\r\n\r\n").expect("Kopfende") + 4;
            while alles.len() < trenner + laenge {
                let gelesen = verbindung.read(&mut stueck).expect("Inhalt innerhalb von 5 Sekunden");
                assert!(gelesen > 0, "Verbindung zu früh geschlossen");
                alles.extend_from_slice(&stueck[..gelesen]);
            }
            (String::from_utf8_lossy(&alles[..trenner]).to_lowercase(), alles[trenner..].to_vec())
        }

        #[tokio::test]
        async fn echter_server_antwortet_ueber_tcp_und_haelt_content_length_bei_head() {
            let (seite, zertifikate) = aufbauen("server-tcp");
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("Port");
            let adresse = listener.local_addr().expect("Adresse");
            let (ende, warten) = tokio::sync::oneshot::channel::<()>();
            let dienst = tokio::spawn(Bedienung::dienen(listener, Bedienung::router(Seite::neu(seite, zertifikate)), async {
                let _ = warten.await;
            }));
            let (get, hol) = tokio::task::spawn_blocking(move || (roh(adresse, "GET", "/app.js"), roh(adresse, "HEAD", "/app.js"))).await.expect("Faden");
            let laenge = inhalt("/app.js").len();
            assert!(get.0.starts_with("http/1.1 200"), "{}", get.0);
            assert_eq!(get.1, inhalt("/app.js"));
            assert!(get.0.contains(&format!("content-length: {laenge}")), "{}", get.0);
            assert!(get.0.contains("content-type: text/javascript; charset=utf-8") && get.0.contains("x-frame-options: deny"), "{}", get.0);
            assert!(hol.0.starts_with("http/1.1 200") && hol.0.contains(&format!("content-length: {laenge}")), "{}", hol.0);
            assert!(hol.1.is_empty());
            let faeden: Vec<_> = (0..8)
                .map(|nummer| {
                    tokio::task::spawn_blocking(move || {
                        let mut verbindung = TcpStream::connect(adresse).expect("verbinden");
                        verbindung.set_read_timeout(Some(std::time::Duration::from_secs(5))).expect("Zeitgrenze");
                        for runde in 0..40 {
                            let (url, _, _) = Seite::DATEIEN[(nummer + runde) % Seite::DATEIEN.len()];
                            let kopf = lesen(&mut verbindung, &format!("HEAD {url} HTTP/1.1\r\nHost: test\r\n\r\n"), 0);
                            assert!(kopf.0.starts_with("http/1.1 200") && kopf.1.is_empty(), "{url}: {}", kopf.0);
                            let voll = lesen(&mut verbindung, &format!("GET {url} HTTP/1.1\r\nHost: test\r\n\r\n"), inhalt(url).len());
                            assert_eq!(voll.1, inhalt(url), "{url}: nach HEAD bleibt die Verbindung benutzbar");
                        }
                    })
                })
                .collect();
            for faden in faeden {
                faden.await.expect("Verbindung ohne Hänger und Abbruch");
            }
            let _ = ende.send(());
            dienst.await.expect("Aufgabe").expect("sauber beendet");
        }

        type Antwort = (String, Vec<u8>, Vec<u8>, String, Option<Vec<u8>>);

        fn echt(name: &str) -> (PathBuf, PathBuf, Zertifikat) {
            let (seite, zertifikate) = aufbauen(name);
            let zertifikat = Zertifikat::mit(zertifikate.clone(), "127.0.0.1", Prozesse);
            assert!(zertifikat.sicherstellen().expect("Zertifikat"));
            (seite, zertifikate, zertifikat)
        }

        fn tls_holen(adresse: SocketAddr, ca: &Path, versionen: &[&'static tokio_rustls::rustls::SupportedProtocolVersion], pfad: &str) -> Result<Antwort, String> {
            use tokio_rustls::rustls::{
                ClientConfig, ClientConnection, RootCertStore, StreamOwned,
                crypto::aws_lc_rs,
                pki_types::{CertificateDer, ServerName, pem::PemObject},
            };
            let mut wurzeln = RootCertStore::empty();
            for zertifikat in CertificateDer::pem_file_iter(ca).map_err(|fehler| fehler.to_string())? {
                wurzeln.add(zertifikat.map_err(|fehler| fehler.to_string())?).map_err(|fehler| fehler.to_string())?;
            }
            let mut konfiguration = ClientConfig::builder_with_provider(std::sync::Arc::new(aws_lc_rs::default_provider()))
                .with_protocol_versions(versionen)
                .map_err(|fehler| fehler.to_string())?
                .with_root_certificates(wurzeln)
                .with_no_client_auth();
            konfiguration.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
            let name = ServerName::try_from("127.0.0.1").map_err(|fehler| fehler.to_string())?;
            let verbindung = ClientConnection::new(std::sync::Arc::new(konfiguration), name).map_err(|fehler| fehler.to_string())?;
            let tcp = TcpStream::connect(adresse).map_err(|fehler| fehler.to_string())?;
            tcp.set_read_timeout(Some(std::time::Duration::from_secs(5))).map_err(|fehler| fehler.to_string())?;
            let mut strom = StreamOwned::new(verbindung, tcp);
            write!(strom, "GET {pfad} HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n").map_err(|fehler| format!("senden: {fehler}"))?;
            let mut alles = Vec::new();
            match strom.read_to_end(&mut alles) {
                Ok(_) => {}
                Err(fehler) if fehler.kind() == std::io::ErrorKind::UnexpectedEof && !alles.is_empty() => {}
                Err(fehler) => return Err(format!("lesen: {fehler}")),
            }
            let trenner = alles.windows(4).position(|fenster| fenster == b"\r\n\r\n").ok_or("kein Kopfende")?;
            let version = strom.conn.protocol_version().map_or_else(|| "keine".to_string(), |version| format!("{version:?}"));
            let kette = strom.conn.peer_certificates().and_then(|kette| kette.first()).map(|zertifikat| zertifikat.as_ref().to_vec());
            Ok((String::from_utf8_lossy(&alles[..trenner]).to_lowercase(), alles[trenner + 4..].to_vec(), strom.conn.alpn_protocol().unwrap_or_default().to_vec(), version, kette))
        }

        async fn tls_dienst(seite: PathBuf, zertifikate: PathBuf, zertifikat: Zertifikat) -> (SocketAddr, tokio::sync::oneshot::Sender<()>, tokio::task::JoinHandle<Result<(), String>>) {
            let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("Port");
            let kontext = std::sync::Arc::new(TlsKontext::neu(zertifikat));
            let listener = TlsListener::starten(tcp, kontext).expect("Listener");
            let adresse = axum::serve::Listener::local_addr(&listener).expect("Adresse");
            let (ende, warten) = tokio::sync::oneshot::channel::<()>();
            let dienst = tokio::spawn(Bedienung::dienen(listener, Bedienung::router(Seite::neu(seite, zertifikate)), async {
                let _ = warten.await;
            }));
            (adresse, ende, dienst)
        }

        async fn holen_tls(adresse: SocketAddr, ca: PathBuf, versionen: Vec<&'static tokio_rustls::rustls::SupportedProtocolVersion>, pfad: &'static str) -> Result<Antwort, String> {
            tokio::task::spawn_blocking(move || tls_holen(adresse, &ca, &versionen, pfad)).await.expect("Faden")
        }

        #[tokio::test]
        async fn tls_seite_liefert_ueber_tls_12_und_13_mit_koepfen_http_11_und_der_stelle() {
            use tokio_rustls::rustls::version::{TLS12, TLS13};
            let (seite, zertifikate, zertifikat) = echt("server-tls");
            let ca = zertifikate.join("ca.crt");
            let (adresse, ende, dienst) = tls_dienst(seite, zertifikate, zertifikat).await;
            for (versionen, soll) in [(vec![&TLS12], "TLSv1_2"), (vec![&TLS13], "TLSv1_3"), (vec![&TLS13, &TLS12], "TLSv1_3")] {
                let (kopf, inhalt_, alpn, version, _) = holen_tls(adresse, ca.clone(), versionen, "/app.js").await.expect("Antwort über TLS");
                assert!(kopf.starts_with("http/1.1 200"), "{kopf}");
                assert_eq!(inhalt_, inhalt("/app.js"));
                assert!(kopf.contains("x-frame-options: deny") && kopf.contains("strict-transport-security: max-age=31536000") && kopf.contains("server: tower"), "{kopf}");
                assert_eq!(alpn, b"http/1.1", "nur HTTP/1.1 wie Python, auch wenn der Client h2 anbietet");
                assert_eq!(version, soll);
            }
            let (_, stelle, _, _, _) = holen_tls(adresse, ca.clone(), vec![&TLS13], "/tower-ca.crt").await.expect("Stelle");
            assert_eq!(stelle, fs::read(&ca).expect("ca.crt"));
            let _ = ende.send(());
            dienst.await.expect("Aufgabe").expect("sauber beendet");
        }

        #[tokio::test]
        async fn tls_klartext_und_muell_werden_ohne_absturz_fallen_gelassen() {
            use tokio_rustls::rustls::version::TLS13;
            let (seite, zertifikate, zertifikat) = echt("server-tls-muell");
            let ca = zertifikate.join("ca.crt");
            let (adresse, ende, dienst) = tls_dienst(seite, zertifikate, zertifikat).await;
            let rohes = tokio::task::spawn_blocking(move || {
                let mut ergebnisse = Vec::new();
                for senden in [&b"GET /app.js HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n"[..], &[0x16, 0x03, 0x01, 0x00, 0x05, 1, 2, 3, 4, 5][..], &[0xff; 4096][..], &[][..]] {
                    let mut verbindung = TcpStream::connect(adresse).expect("verbinden");
                    verbindung.set_read_timeout(Some(std::time::Duration::from_millis(500))).expect("Zeitgrenze");
                    let _ = verbindung.write_all(senden);
                    let mut antwort = Vec::new();
                    let _ = verbindung.read_to_end(&mut antwort);
                    ergebnisse.push(antwort);
                }
                ergebnisse
            })
            .await
            .expect("Faden");
            for antwort in &rohes {
                assert!(!antwort.starts_with(b"HTTP/"), "Klartext bekommt nie eine HTTP-Antwort: {:?}", String::from_utf8_lossy(antwort));
            }
            let (kopf, inhalt_, ..) = holen_tls(adresse, ca, vec![&TLS13], "/app.js").await.expect("Seite lebt weiter");
            assert!(kopf.starts_with("http/1.1 200"), "{kopf}");
            assert_eq!(inhalt_, inhalt("/app.js"));
            let _ = ende.send(());
            dienst.await.expect("Aufgabe").expect("sauber beendet");
        }

        #[tokio::test]
        async fn tls_neues_zertifikat_wird_beim_naechsten_handschlag_geladen_und_kaputtes_nie() {
            use tokio_rustls::rustls::version::TLS13;
            let (seite, zertifikate, zertifikat) = echt("server-tls-neu");
            let ca = zertifikate.join("ca.crt");
            let (adresse, ende, dienst) = tls_dienst(seite, zertifikate.clone(), Zertifikat::mit(zertifikate.clone(), "127.0.0.1", Prozesse)).await;
            let kette = |antwort: Antwort| antwort.4.expect("Zertifikat des Servers");
            let erste = kette(holen_tls(adresse, ca.clone(), vec![&TLS13], "/app.js").await.expect("erste"));
            assert_eq!(erste, kette(holen_tls(adresse, ca.clone(), vec![&TLS13], "/app.js").await.expect("gleich")), "ohne Änderung bleibt das Zertifikat");
            for name in ["server.crt", "server.key"] {
                fs::remove_file(zertifikate.join(name)).expect("löschen");
            }
            assert!(zertifikat.sicherstellen().expect("erneuern"));
            let zweite = kette(holen_tls(adresse, ca.clone(), vec![&TLS13], "/app.js").await.expect("zweite"));
            assert_ne!(erste, zweite, "geänderter Zeitstempel lädt neu");
            fs::write(zertifikate.join("server.crt"), "kaputt").expect("kaputt");
            let dritte = kette(holen_tls(adresse, ca.clone(), vec![&TLS13], "/app.js").await.expect("dritte"));
            assert_eq!(zweite, dritte, "ein unlesbares Zertifikat ersetzt das laufende nie");
            let _ = ende.send(());
            dienst.await.expect("Aufgabe").expect("sauber beendet");
        }

        #[test]
        fn tls_kontext_prueft_das_zertifikat_einmal_am_tag_und_haelt_bei_fehlern_das_alte() {
            let (_, zertifikate, _) = echt("server-tls-tag");
            let attrappe = Opensslattrappe::neu(true);
            let kontext = TlsKontext::neu(Zertifikat::mit(zertifikate.clone(), "127.0.0.1", attrappe.clone()));
            assert!(kontext.broken().is_empty());
            let ((), text) = crate::fundament::tests::fundament::mitschreiben(|| {
                kontext.aktuell().expect("geladen");
                kontext.aktuell().expect("zwischengespeichert");
            });
            assert_eq!(text.matches("was=geladen").count(), 1, "nur einmal geladen: {text}");
            assert!(attrappe.aufrufe().is_empty(), "innerhalb eines Tages kein openssl");
            let tag = std::time::Duration::from_secs(86_400);
            let zurueck = |stunden: u64| std::time::Instant::now().checked_sub(tag + std::time::Duration::from_secs(stunden * 3600)).expect("Zeit");
            kontext.stand.lock().expect("Sperre").geprueft = zurueck(1);
            kontext.aktuell().expect("geprüft");
            kontext.aktuell().expect("nicht erneut");
            let aufrufe = attrappe.aufrufe();
            assert_eq!(aufrufe.len(), 1, "genau eine Prüfung nach einem Tag: {aufrufe:?}");
            assert_eq!(&aufrufe[0][1..4], ["x509", "-checkend", "2592000"]);
            let alt = fs::read(zertifikate.join("server.crt")).expect("alt");
            let mut scheitert = Opensslattrappe::neu(true);
            scheitert.scheitert_bei = Some("-in");
            let kontext = TlsKontext::neu(Zertifikat::mit(zertifikate.clone(), "127.0.0.1", scheitert.clone()));
            kontext.aktuell().expect("geladen");
            kontext.stand.lock().expect("Sperre").geprueft = zurueck(1);
            let (angenommen, text) = crate::fundament::tests::fundament::mitschreiben(|| kontext.aktuell());
            assert!(angenommen.is_ok(), "bei gescheiterter Erneuerung trägt das alte Zertifikat weiter");
            assert!(text.contains("Zertifikat konnte nicht erneuert werden"), "{text}");
            assert_eq!(fs::read(zertifikate.join("server.crt")).expect("unverändert"), alt);
        }

        #[test]
        fn tls_kontext_regeln_halten_den_takt_hoechstens_einen_tag() {
            let (_, zertifikate, _) = echt("server-tls-regel");
            let mut kontext = TlsKontext::neu(Zertifikat::mit(zertifikate, "127.0.0.1", Prozesse));
            for takt in [std::time::Duration::ZERO, std::time::Duration::from_secs(86_401)] {
                kontext.takt = takt;
                assert_eq!(kontext.broken(), vec!["Die Prüfung des Zertifikats liegt höchstens einen Tag auseinander"], "{takt:?}");
            }
            kontext.takt = std::time::Duration::from_secs(86_400);
            assert!(kontext.broken().is_empty());
        }

        #[test]
        fn tls_handschlag_protokolliert_gescheiterte_und_stumme_verbindungen_ohne_zu_blockieren() {
            let laufzeit = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("Laufzeit");
            let (_, zertifikate, _) = echt("server-tls-handschlag");
            let ((), text) = crate::fundament::tests::fundament::mitschreiben(|| {
                laufzeit.block_on(async {
                    let kontext = std::sync::Arc::new(TlsKontext::neu(Zertifikat::mit(zertifikate, "127.0.0.1", Prozesse)));
                    let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("Port");
                    let adresse = tcp.local_addr().expect("Adresse");
                    let (sender, mut empfaenger) = tokio::sync::mpsc::channel(4);
                    let mut muell = TcpStream::connect(adresse).expect("verbinden");
                    muell.write_all(b"GET / HTTP/1.1\r\nHost: test\r\n\r\n").expect("senden");
                    let (strom, von) = tcp.accept().await.expect("angenommen");
                    TlsListener::handschlag(strom, von, kontext.clone(), sender.clone(), std::time::Duration::from_secs(5)).await;
                    let _stumm = TcpStream::connect(adresse).expect("verbinden");
                    let (strom, von) = tcp.accept().await.expect("angenommen");
                    TlsListener::handschlag(strom, von, kontext, sender, std::time::Duration::from_millis(100)).await;
                    assert!(empfaenger.try_recv().is_err(), "gescheiterte Handschläge erreichen den Server nie");
                });
            });
            let zeilen: Vec<&str> = text.lines().filter(|zeile| zeile.contains("quelle=TlsListener")).collect();
            assert_eq!(zeilen.len(), 2, "{text}");
            for zeile in &zeilen {
                assert!(zeile.contains("was=handschlag") && zeile.contains("wo=127.0.0.1") && zeile.contains("dauer="), "{zeile}");
            }
            assert!(zeilen[1].contains("Zeitlimit 100 ms überschritten"), "{}", zeilen[1]);
        }

        #[test]
        fn ort_liest_den_tls_ordner_aus_werft_tls() {
            let ort = Ort::aus(None, None, PathBuf::from("/opt/strecke")).expect("Ort");
            assert_eq!(ort.tls(), Path::new(Ort::TLS));
            assert_eq!(Ort::aus(None, None, PathBuf::new()).expect("Ort").mit_tls(Some("/tmp/anders".into())).tls(), Path::new("/tmp/anders"));
            assert_eq!(ort.mit_tls(Some("".into())).tls(), Path::new(Ort::TLS), "leer heißt Standard");
        }

        #[derive(Clone)]
        struct Towerattrappe;

        impl Part for Towerattrappe {
            type Level = crate::Tier<1>;
            const NAME: &'static str = "Towerattrappe";
        }

        impl crate::Foundation for Towerattrappe {}

        impl crate::Prozess for Towerattrappe {
            fn starten(&self, befehl: &crate::Befehl) -> Result<crate::Ausgabe, crate::Fehlschlag> {
                let teile: Vec<String> = befehl.argumente.iter().map(|teil| teil.to_string_lossy().into_owned()).collect();
                let aus = match (teile[0].as_str(), teile.get(1).map(String::as_str)) {
                    ("df", _) => "1B-blocks Avail\n500000000000 250000000000\n240000000000 100000000000\n".to_owned(),
                    ("systemctl", Some("is-active")) => format!("{}inactive\n", "active\n".repeat(7)),
                    ("systemctl", Some("show")) => "@1796900400\n".to_owned(),
                    ("ps", _) => "  125 claude -p --model sonnet /srv/pruef/ki/beispiel\n".to_owned(),
                    _ => String::new(),
                };
                Ok(crate::Ausgabe { code: 0, aus, fehler: String::new() })
            }
        }

        type Testlage = crate::Lage<Towerattrappe, super::Netzattrappe>;

        const CRATE: &[u8] = br#"{"crate": {"max_version": "0.2.1", "downloads": 1234, "updated_at": "2026-12-08T10:00:00.123456+00:00"}}"#;

        fn jetzt() -> f64 {
            1_796_814_000.0
        }

        fn beispiel() -> PathBuf {
            crate::fundament::tests::Quelle::wurzel().join("tests/beispiele/lage")
        }

        fn kopieren(von: &Path, nach: &Path) {
            fs::create_dir_all(nach).expect("Ordner");
            for eintrag in fs::read_dir(von).expect("lesen").flatten() {
                let ziel = nach.join(eintrag.file_name());
                if eintrag.path().is_dir() {
                    kopieren(&eintrag.path(), &ziel);
                } else {
                    fs::copy(eintrag.path(), ziel).expect("kopieren");
                }
            }
        }

        fn pflanzen(wurzel: &Path) {
            kopieren(&beispiel().join("wurzel"), wurzel);
            let status = wurzel.join("srv/pruef/projekte/beispiel/target/strecke/status.json");
            fs::create_dir_all(status.parent().expect("Ordner")).expect("Ordner");
            fs::copy(beispiel().join("projekt-status.json"), status).expect("Prüfstatus");
        }

        fn lage(name: &str, antworten: Vec<Result<crate::Antwort, crate::Netzfehler>>) -> (Testlage, PathBuf) {
            let wurzel = crate::fundament::tests::ordner(name).join("wurzel");
            pflanzen(&wurzel);
            let tower = crate::Tower::mit(wurzel.clone(), &crate::Einstellungen::standard(), Towerattrappe);
            let crates = crate::Crates::mit(super::Netzattrappe::mit(antworten), jetzt);
            let lage = crate::Lage::mit(
                wurzel.clone(),
                wurzel.join("srv/pruef/strecke/ki-kasse.json"),
                vec![wurzel.join("srv/seite/ki-kasse.json")],
                wurzel.join("srv/pruef/.config/pruef/anthropic-key"),
                tower,
                crates,
                jetzt,
            );
            (lage, wurzel)
        }

        fn kompakt(wert: &crate::JsonWert, wurzel: &Path) -> String {
            crate::JsonSchreiber::ZEILE.text(wert).replace(&wurzel.to_string_lossy().into_owned(), "@")
        }

        fn erwartet() -> String {
            erwartet_aus("erwartet.json")
        }

        fn erwartet_aus(datei: &str) -> String {
            let roh = fs::read(beispiel().join(datei)).expect("erwartete Datei");
            crate::JsonSchreiber::ZEILE.text(&crate::JsonLeser::lesen(&roh).expect("gültig"))
        }

        fn neue_teile(status: &crate::JsonWert) -> crate::JsonWert {
            let mut teile: Vec<(String, crate::JsonWert)> = ["fassung", "tagebuch", "gespraech", "tresor", "gesamt", "anweisungen"]
                .iter()
                .map(|name| ((*name).to_owned(), status.feld(name).cloned().unwrap_or(crate::JsonWert::Nichts)))
                .collect();
            teile.push(("verlauf".to_owned(), status.feld("ki").and_then(|ki| ki.feld("verlauf")).cloned().unwrap_or(crate::JsonWert::Nichts)));
            crate::JsonWert::Tafel(teile)
        }

        fn namen(wert: &crate::JsonWert) -> Vec<String> {
            match wert {
                crate::JsonWert::Tafel(paare) => paare.iter().map(|(name, _)| name.clone()).collect(),
                _ => Vec::new(),
            }
        }

        fn seite_fehlt() -> PathBuf {
            beispiel().join("seite-fehlt")
        }

        #[test]
        fn status_gleicht_dem_von_python_erzeugten_beispiel_zeichen_fuer_zeichen() {
            let (lage, wurzel) = lage("status-beispiel", vec![super::Netzattrappe::antwort(200, CRATE)]);
            let status = lage.status(&seite_fehlt()).expect("Status");
            let rust = kompakt(&neue_teile(&status), &wurzel);
            let python = erwartet_aus("erwartet-status.json");
            assert!(rust == python, "{}", abweichung(&rust, &python));
            assert_eq!(namen(&status), ["stand", "tower", "projekte", "freigaben", "ki", "fassung", "tagebuch", "gespraech", "tresor", "gesamt", "anweisungen"]);
            assert_eq!(namen(status.feld("ki").expect("ki")).last().map(String::as_str), Some("verlauf"));
            let mut lage_allein = status.clone();
            if let crate::JsonWert::Tafel(paare) = &mut lage_allein {
                paare.truncate(5);
            }
            if let Some(crate::JsonWert::Tafel(ki)) = lage_allein.feld_mut("ki") {
                ki.retain(|(name, _)| name != "verlauf");
            }
            assert_eq!(kompakt(&lage_allein, &wurzel), erwartet(), "der Status beginnt mit der unveränderten Lage");
        }

        #[test]
        fn status_uebersteht_verdorbene_dateien_ohne_panik_und_mit_python_rueckfall() {
            let (heil, heil_wurzel) = lage("status-heil", vec![super::Netzattrappe::antwort(200, CRATE)]);
            let heil = kompakt(&neue_teile(&heil.status(&seite_fehlt()).expect("Status")), &heil_wurzel);
            let (lage, wurzel) = lage("status-verdorben", vec![super::Netzattrappe::antwort(200, CRATE)]);
            for (datei, inhalt) in [
                ("srv/pruef/strecke/tagebuch.jsonl", &b"\xff\xfe{kaputt\n[1, 2]\n{\"zeit\": \"x\", \"art\": \"lauf\"}\n"[..]),
                ("srv/seite/tagebuch.jsonl", b"{\"zeit\": 1796803000.0, \"art\": \"neu\"}\n"),
                ("srv/auftrag/tagebuch.jsonl", b"\x00\x01\x02"),
                ("srv/pruef/berichte/beispiel-20261209-101010/verlauf.jsonl", b"\xff\n{\"art\": 1}\nnull\n"),
                ("srv/auftrag/tresor.json", b"[1, 2"),
                ("srv/auftrag/console.json", b"\"nur Text\""),
                ("srv/seite/anweisungen.json", b"{\"id\": 1}"),
            ] {
                fs::write(wurzel.join(datei), inhalt).expect("verderben");
            }
            let status = lage.status(&seite_fehlt()).expect("verdorbene Dateien lassen den Status leben");
            let text = kompakt(&neue_teile(&status), &wurzel);
            assert_ne!(text, heil, "Gegenprobe: die verdorbenen Dateien wurden wirklich gelesen");
            assert!(text.contains(r#""tagebuch": [{"zeit": "–", "art": "lauf", "projekt": "", "text": ""}]"#), "{text}");
            assert!(text.contains(r#""gespraech": [], "#), "{text}");
            assert!(text.contains(r#""anweisungen": []"#), "{text}");
            assert!(text.contains(r#""schritte": [{"zeit": "–", "modell": "", "art": "1", "text": ""}]"#), "{text}");
            assert!(text.contains(r#""ok": false, "fehler": "noch keine Abfrage", "kosten": null, "bereich": "", "bis": "", "abgefragt": "–""#), "{text}");
            assert!(text.contains(r#""allgemein": [{"art": "anthropic-key", "titel": "API-Schlüssel (KI)", "vorhanden": false"#), "{text}");
            fs::remove_dir_all(wurzel.join("srv/pruef/berichte")).expect("Berichte weg");
            let ohne = kompakt(&lage.status(&seite_fehlt()).expect("ohne Berichte").feld("ki").expect("ki").feld("verlauf").expect("verlauf").clone(), &wurzel);
            assert_eq!(ohne, r#"{"name": "", "schritte": []}"#);
        }

        #[test]
        fn gesamt_nimmt_die_console_nur_wenn_sie_mehr_zaehlt() {
            let (lage, wurzel) = lage("status-console", vec![super::Netzattrappe::antwort(200, CRATE)]);
            let console = fs::read_to_string(wurzel.join("srv/auftrag/console.json")).expect("Console");
            fs::write(wurzel.join("srv/auftrag/console.json"), console.replace("\"kosten\": 2.5,\n  \"name\"", "\"kosten\": 5,\n  \"name\"")).expect("Console");
            let gesamt = kompakt(lage.status(&seite_fehlt()).expect("Status").feld("gesamt").expect("gesamt"), &wurzel);
            assert!(gesamt.starts_with(r#"{"budget": 200.0, "reserviert": 37.35, "frei": 162.65, "verbraucht": 5, "rest": 195.0, "quelle": "Console", "stand": "09.12. 11:30""#), "{gesamt}");
            let leer = crate::fundament::tests::ordner("status-leer").join("wurzel");
            pflanzen(&leer);
            fs::write(leer.join("srv/seite/projekte.json"), r#"{"projekte": {}, "abrechnung": {"tag": 17, "uhrzeit": "10:19"}}"#).expect("Liste");
            let (lage, _) = lage_in(&leer);
            let gesamt = kompakt(lage.status(&seite_fehlt()).expect("Status").feld("gesamt").expect("gesamt"), &leer);
            assert!(gesamt.contains(r#""reserviert": 0, "#), "{gesamt}");
            assert!(gesamt.ends_with(r#""abrechnung": {"tag": 17, "uhrzeit": "10:19"}, "beginn": "2026-11-17T10:19+01:00", "ende": "2026-12-17T10:19+01:00"}"#), "{gesamt}");
        }

        fn lage_in(wurzel: &Path) -> (Testlage, PathBuf) {
            let tower = crate::Tower::mit(wurzel.to_path_buf(), &crate::Einstellungen::standard(), Towerattrappe);
            let crates = crate::Crates::mit(super::Netzattrappe::mit(vec![super::Netzattrappe::antwort(200, CRATE)]), jetzt);
            let kasse = wurzel.join("srv/pruef/strecke/ki-kasse.json");
            (
                crate::Lage::mit(wurzel.to_path_buf(), kasse, vec![wurzel.join("srv/seite/ki-kasse.json")], wurzel.join("srv/pruef/.config/pruef/anthropic-key"), tower, crates, jetzt),
                wurzel.to_path_buf(),
            )
        }

        #[test]
        fn abrechnungszeitraum_rechnet_wie_python_auch_ueber_die_zeitumstellung() {
            let liste = |abrechnung: &str| {
                let datei = crate::fundament::tests::ordner("abrechnung").join(format!("{}.json", abrechnung.len()));
                fs::create_dir_all(datei.parent().expect("Ordner")).expect("Ordner");
                fs::write(&datei, format!(r#"{{"projekte": {{}}, "abrechnung": {abrechnung}}}"#)).expect("Liste");
                crate::Projektliste::oeffnen(&datei)
            };
            let leer = crate::fundament::tests::ordner("abrechnung-kasse").join("fehlt.json");
            let zeitraum = |zeit: i64, abrechnung: &str| crate::KiKasse::oeffnen_nach(&leer, &[], "chat", zeit, &liste(abrechnung)).zeitraum();
            let paar = |beginn: &str, ende: &str| (beginn.to_owned(), ende.to_owned());
            let normal = r#"{"tag": 17, "uhrzeit": "10:19"}"#;
            assert_eq!(zeitraum(1_796_814_000, normal), paar("2026-11-17T10:19+01:00", "2026-12-17T10:19+01:00"));
            assert_eq!(zeitraum(1_797_499_140, normal), paar("2026-12-17T10:19+01:00", "2027-01-17T10:19+01:00"), "genau zum Reset beginnt der neue Zeitraum");
            assert_eq!(zeitraum(1_797_499_139, normal), paar("2026-11-17T10:19+01:00", "2026-12-17T10:19+01:00"), "Gegenprobe: eine Sekunde davor gilt der alte");
            let nacht = r#"{"tag": 28, "uhrzeit": "02:30"}"#;
            assert_eq!(zeitraum(1_800_000_000, nacht), paar("2026-12-28T02:30+01:00", "2027-01-28T02:30+01:00"));
            assert_eq!(zeitraum(1_806_573_600, nacht), paar("2027-03-28T02:30+01:00", "2027-04-28T02:30+02:00"), "Lücke der Sommerzeit wie Python");
            assert_eq!(zeitraum(1_804_244_400, nacht), paar("2027-02-28T02:30+01:00", "2027-03-28T02:30+01:00"));
            assert_eq!(zeitraum(1_793_000_000, r#"{"tag": 25, "uhrzeit": "02:30"}"#), paar("2026-10-25T02:30+02:00", "2026-11-25T02:30+01:00"), "doppelte Stunde nimmt die erste");
            assert_eq!(zeitraum(1_806_573_600, r#"{"tag": 28, "uhrzeit": "23:59\n"}"#), paar("2027-03-28T23:59+02:00", "2027-04-28T23:59+02:00"));
            assert_eq!(zeitraum(1_767_225_600, r#"{"tag": 1, "uhrzeit": "00:00"}"#), paar("2026-01-01T00:00+01:00", "2026-02-01T00:00+01:00"));
            for kaputt in [
                r#"{"tag": 29, "uhrzeit": "10:19"}"#,
                r#"{"tag": 0, "uhrzeit": "10:19"}"#,
                r#"{"tag": 17.0, "uhrzeit": "10:19"}"#,
                r#"{"tag": true, "uhrzeit": "10:19"}"#,
                r#"{"tag": 17, "uhrzeit": "24:00"}"#,
                r#"{"tag": 17, "uhrzeit": "1:19"}"#,
                r#"{"tag": 17, "uhrzeit": "10:60"}"#,
                r#"{"tag": 17, "uhrzeit": 1019}"#,
                r#"{"tag": 99999999999999999999999, "uhrzeit": "10:19"}"#,
                "[]",
                "null",
            ] {
                assert_eq!(liste(kaputt).abrechnung(), (1, "00:00".to_owned(), 0), "{kaputt}");
                assert_eq!(zeitraum(1_796_814_000, kaputt), paar("2026-12-01T00:00+01:00", "2027-01-01T00:00+01:00"), "{kaputt}");
            }
        }

        #[test]
        fn fassung_ist_der_sha256_der_drei_seitendateien_wie_python() {
            let (lage, _) = lage("fassung", Vec::new());
            let seite = crate::fundament::tests::ordner("fassung-seite");
            fs::create_dir_all(&seite).expect("Seite");
            fs::write(seite.join("index.html"), "<p>x</p>").expect("index");
            fs::write(seite.join("styles.css"), "body{}").expect("styles");
            assert_eq!(lage.fassung(&seite), "f176e904a488c38b", "fehlende app.js zählt mit ihrem Namen wie in Python");
            fs::write(seite.join("app.js"), "neu").expect("app");
            assert_eq!(lage.fassung(&seite), "f176e904a488c38b", "die Fassung bleibt für den Prozess fest wie in Python");
            let (frisch, _) = self::lage("fassung-frisch", Vec::new());
            assert_ne!(frisch.fassung(&seite), "f176e904a488c38b", "Gegenprobe: ein anderer Inhalt gibt eine andere Fassung");
        }

        #[test]
        fn bericht_gleicht_python_und_fehlt_ohne_ordner() {
            let (lage, wurzel) = lage("bericht-beispiel", Vec::new());
            let berichte = crate::JsonWert::Liste(["beispiel-20261209-101010", "beispiel-20261208-090000"].iter().map(|name| lage.bericht(name).expect("lesbar").expect("vorhanden")).collect());
            let rust = kompakt(&berichte, &wurzel);
            let python = erwartet_aus("erwartet-bericht.json");
            assert!(rust == python, "{}", abweichung(&rust, &python));
            assert_eq!(lage.bericht("gibt-es-nicht"), Ok(None));
            let ordner = wurzel.join("srv/pruef/berichte/zeilen");
            fs::create_dir_all(&ordner).expect("Ordner");
            fs::write(ordner.join("bericht.md"), b"eins\r\nzwei\rdrei\xff\n").expect("Bericht");
            fs::create_dir_all(ordner.join("reparatur.patch")).expect("Ordner statt Datei");
            let wert = lage.bericht("zeilen").expect("lesbar").expect("vorhanden");
            assert_eq!(
                crate::JsonSchreiber::ZEILE.text(&wert),
                "{\"name\": \"zeilen\", \"bericht\": \"eins\\nzwei\\ndrei\u{fffd}\\n\", \"patch\": \"\"}",
                "Zeilenenden und Ersatzzeichen wie read_text"
            );
        }

        #[test]
        fn bericht_liest_keinen_verweis_und_nichts_ausserhalb_der_berichte() {
            let (lage, wurzel) = lage("bericht-verweis", Vec::new());
            fs::write(wurzel.join("geheim"), "sk-ant-api03-GEHEIMGEHEIMGEHEIM").expect("Geheimnis");
            let ordner = wurzel.join("srv/pruef/berichte/verweis");
            fs::create_dir_all(&ordner).expect("Ordner");
            fs::write(ordner.join("bericht.md"), "echt").expect("Bericht");
            let echt = lage.bericht("verweis").expect("lesbar").expect("vorhanden");
            assert!(crate::JsonSchreiber::ZEILE.text(&echt).contains("\"bericht\": \"echt\""), "Gegenprobe: gewöhnliche Datei wird gelesen");
            fs::remove_file(ordner.join("bericht.md")).expect("weg");
            std::os::unix::fs::symlink(wurzel.join("geheim"), ordner.join("bericht.md")).expect("Verweis");
            assert!(fs::read_to_string(ordner.join("bericht.md")).expect("Gegenprobe").contains("GEHEIM"), "gewöhnliches Lesen folgt dem Verweis");
            assert!(lage.bericht("verweis").is_err(), "Verweis wird nicht gelesen");
            fs::remove_file(ordner.join("bericht.md")).expect("weg");
            fs::create_dir_all(wurzel.join("aussen")).expect("Ordner");
            fs::write(wurzel.join("aussen/bericht.md"), "AUSSEN").expect("Außen");
            std::os::unix::fs::symlink(wurzel.join("aussen"), wurzel.join("srv/pruef/berichte/fremd")).expect("Ordnerverweis");
            assert!(lage.bericht("fremd").is_err(), "Ordner außerhalb der Berichte wird nicht gelesen");
        }

        #[tokio::test]
        async fn bericht_route_antwortet_wie_python() {
            let (lage, wurzel) = lage("bericht-route", Vec::new());
            let (seite, zertifikate) = aufbauen("bericht-route-seite");
            let lage = std::sync::Arc::new(lage);
            let router = Bedienung::router(Seite::neu(seite.clone(), zertifikate.clone()).mit_berichten(std::sync::Arc::new(move |name| lage.bericht(name))));
            let (status, kopf, koerper) = holen(&router, Method::GET, "/api/bericht/beispiel-20261209-101010").await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!((wert(&kopf, "content-type"), wert(&kopf, "cache-control")), ("application/json; charset=utf-8", "no-store"));
            sicherheitskoepfe(&kopf);
            let text = String::from_utf8(koerper).expect("UTF-8");
            assert!(text.starts_with(r#"{"name": "beispiel-20261209-101010", "bericht": ""#) && text.contains("+fn main()"), "{text}");
            let (status, _, koerper) = holen(&router, Method::HEAD, "/api/bericht/beispiel-20261209-101010").await;
            assert!(status == StatusCode::OK && koerper.is_empty());
            let (status, _, koerper) = holen(&router, Method::GET, "/api/bericht/gibt-es-nicht").await;
            assert_eq!((status, koerper), (StatusCode::NOT_FOUND, br#"{"error": {"code": "not_found", "message": "Diesen Bericht gibt es nicht."}}"#.to_vec()));
            for falsch in ["/api/bericht/", "/api/bericht/Gross", "/api/bericht/a_b", "/api/bericht/a/b", "/api/bericht/..", "/api/bericht/%2e%2e"] {
                let (status, _, koerper) = holen(&router, Method::GET, falsch).await;
                assert_eq!((status, koerper), (StatusCode::NOT_FOUND, UNBEKANNT.as_bytes().to_vec()), "{falsch}");
            }
            fs::write(wurzel.join("srv/pruef/berichte/datei"), "keine Mappe").expect("Datei");
            let (status, _, _) = holen(&router, Method::GET, "/api/bericht/datei").await;
            assert_eq!(status, StatusCode::NOT_FOUND, "nur Ordner sind Berichte");
            let ohne = Bedienung::router(Seite::neu(seite, zertifikate));
            let (status, _, koerper) = holen(&ohne, Method::GET, "/api/bericht/beispiel-20261209-101010").await;
            assert_eq!((status, koerper), (StatusCode::NOT_FOUND, UNBEKANNT.as_bytes().to_vec()), "ohne Berichtquelle bleibt der alte 404");
        }

        fn abweichung(links: &str, rechts: &str) -> String {
            let stelle = links.bytes().zip(rechts.bytes()).position(|(eins, zwei)| eins != zwei).unwrap_or(links.len().min(rechts.len()));
            let ausschnitt = |text: &str| text.chars().skip(text[..stelle.min(text.len())].chars().count().saturating_sub(60)).take(140).collect::<String>();
            format!("erste Abweichung bei Byte {stelle}:\n  Rust:   {}\n  Python: {}", ausschnitt(links), ausschnitt(rechts))
        }

        #[test]
        fn lage_gleicht_dem_von_python_erzeugten_beispiel_zeichen_fuer_zeichen() {
            let (lage, wurzel) = lage("lage-beispiel", vec![super::Netzattrappe::antwort(200, CRATE)]);
            assert!(lage.broken().is_empty());
            let rust = kompakt(&lage.lage().expect("Lage"), &wurzel);
            let python = erwartet();
            assert!(rust == python, "{}", abweichung(&rust, &python));
            let wieder = kompakt(&lage.lage().expect("zweite Lage"), &wurzel);
            assert_eq!(wieder, rust, "die zweite Lage kommt aus dem Merker und weicht nicht ab");
        }

        #[test]
        fn lage_hat_die_schluessel_in_der_reihenfolge_von_python() {
            let (lage, _) = lage("lage-schluessel", vec![super::Netzattrappe::antwort(200, CRATE)]);
            let wert = lage.lage().expect("Lage");
            let namen = |wert: &crate::JsonWert| match wert {
                crate::JsonWert::Tafel(paare) => paare.iter().map(|(name, _)| name.clone()).collect::<Vec<_>>(),
                _ => Vec::new(),
            };
            assert_eq!(namen(&wert), ["stand", "tower", "projekte", "freigaben", "ki"]);
            assert_eq!(namen(wert.feld("ki").expect("ki")), ["monat", "heute", "reparaturen", "chat", "zustand", "grund", "berichte", "arbeitet_gerade"]);
            let crate::JsonWert::Liste(projekte) = wert.feld("projekte").expect("Projekte") else { panic!("Liste erwartet") };
            assert_eq!(projekte.len(), 2);
            assert_eq!(
                namen(&projekte[0]),
                [
                    "kennung",
                    "titel",
                    "github",
                    "einrichtung",
                    "kasse",
                    "hochrechnung",
                    "kostenbuch",
                    "budget",
                    "kosten",
                    "sperre",
                    "ergebnis",
                    "hinweis",
                    "letzter",
                    "dauer",
                    "naechster",
                    "bericht",
                    "ki_bericht",
                    "ki_offen",
                    "pruefungen",
                    "auftrag",
                    "regeln",
                    "moment",
                    "roadmap",
                    "sprache",
                    "veroeffentlichung",
                    "vorschau",
                    "gruendung",
                    "erledigt",
                    "warteschlange"
                ]
            );
        }

        #[test]
        fn lage_ohne_erreichbares_crates_io_und_ohne_schluessel_faellt_ruhig_zurueck() {
            let (lage, wurzel) = lage("lage-offline", Vec::new());
            fs::remove_file(wurzel.join("srv/pruef/.config/pruef/anthropic-key")).expect("Schlüssel weg");
            let wert = lage.lage().expect("Lage");
            let text = crate::JsonSchreiber::ZEILE.text(&wert);
            assert!(text.contains(r#""version": "", "downloads": 0, "zeit": "", "erreichbar": false"#) && text.contains(r#""zustand": "fehlt""#), "{text}");
            assert!(!text.contains("downloads\": 1234"));
        }

        #[test]
        fn lage_meldet_unlesbare_tower_zahlen_als_fehler_statt_zu_panikieren() {
            let (lage, wurzel) = lage("lage-ohne-meminfo", Vec::new());
            fs::remove_file(wurzel.join("proc/meminfo")).expect("meminfo weg");
            let fehler = lage.lage().expect_err("ohne meminfo keine Zahlen");
            assert!(fehler.contains("meminfo"), "{fehler}");
        }

        #[test]
        fn lage_rechnet_zahlformate_wie_python() {
            assert_eq!(Testlage::gb(16_384_000_000.0), "16 GB");
            assert_eq!(Testlage::gb(1_234_567_000_000.0), "1.235 GB");
            assert_eq!(Testlage::gb(0.0), "0 GB");
            assert_eq!(Testlage::menge(2.5e12), "2,5 TB");
            assert_eq!(Testlage::menge(999e9), "999 GB");
            assert_eq!(Testlage::geld(1.005), "1,00");
            assert_eq!(Testlage::geld(12.0), "12,00");
            assert_eq!(Testlage::dauer(119.9), "119 s");
            assert_eq!(Testlage::dauer(f64::NAN), "0 s");
            assert_eq!(Testlage::grob(59.0), "weniger als 1 min");
            assert_eq!(Testlage::grob(7_199.0), "119 min");
            assert_eq!(Testlage::grob(7_200.0), "2 h");
            assert_eq!(crate::Uhr::isominute(crate::Uhr::monatsanfang(crate::Uhr::tage(2026, 6, 15)), 0), "2026-06-01T00:00+02:00");
            assert_eq!(crate::Uhr::isominute(crate::Uhr::tage(2027, 1, 1), 0), "2027-01-01T00:00+01:00");
            assert_eq!(Testlage::iso("2026-12-08T10:00:00.123456+00:00"), Some(1_796_724_000.123_456));
            assert_eq!(Testlage::iso("2026-12-08T11:00:00+01:00"), Some(1_796_724_000.0));
            assert_eq!(Testlage::iso("2026-12-08T10:00:00Z"), Some(1_796_724_000.0));
            for kaputt in ["", "x", "2026-12-08", "2026-12-08T", "2026-12-08T10", "2026-12-08T10:00:00+", "2026-12-08T10:00:00+xx:yy", "2026-13"] {
                assert!(Testlage::iso(kaputt).is_none() || kaputt == "2026-12-08T10", "{kaputt}");
            }
        }

        #[test]
        fn lage_gliedert_regeln_wie_python() {
            let wert = crate::JsonWert::Tafel(Testlage::gliedern(
                "# Titel\n\n## Muss\n- Jede Datei bleibt ein Monolith. Wächter: ein Test\n- Nie raten.\n  Wächter: nichts prüft das\n  Heimat: Hauptdatei\n1. Tests laufen\n| a | b |\n| --- | :---: |\n| 1 | 2 |\n```\n- nicht zählen\n```\nOhne Aufzählung",
            ));
            assert_eq!(
                crate::JsonSchreiber::ZEILE.text(&wert),
                concat!(
                    r#"{"titel": "Titel", "abschnitte": [{"titel": "Muss", "zeilen": ["#,
                    r#"{"text": "Jede Datei bleibt ein Monolith.", "art": "pflicht", "waechter": "ein Test", "zeile": 3, "bis": 3}, "#,
                    r#"{"text": "Nie raten.", "art": "verbot", "waechter": "nichts prüft das", "zeile": 4, "bis": 6, "heimat": "Hauptdatei"}, "#,
                    r#"{"text": "Tests laufen", "art": "regel", "waechter": "", "zeile": 7, "bis": 7}, "#,
                    r#"{"text": "Ohne Aufzählung", "art": "regel", "waechter": "", "zeile": 14, "bis": 14}], "#,
                    r#""tabelle": [["a", "b"], ["1", "2"]], "zeile": 2}], "bewacht": 1, "regeln": 4}"#
                )
            );
            let leer = crate::JsonWert::Tafel(Testlage::gliedern(""));
            assert_eq!(crate::JsonSchreiber::ZEILE.text(&leer), r#"{"titel": "", "abschnitte": [], "bewacht": 0, "regeln": 0}"#);
            let ohne_abschnitt = crate::JsonWert::Tafel(Testlage::gliedern("- Kein Zugriff"));
            assert!(crate::JsonSchreiber::ZEILE.text(&ohne_abschnitt).contains(r#""titel": "Grundsatz""#));
            assert_eq!(
                [Testlage::regelart("Kein Raten"), Testlage::regelart("Das muss sein"), Testlage::regelart("Etwas ist Pflicht"), Testlage::regelart("Sonst")],
                ["verbot", "pflicht", "pflicht", "regel"]
            );
        }

        #[tokio::test]
        async fn status_route_liefert_die_lage_mit_koepfen_und_ohne_lage_den_alten_404() {
            let (lage, wurzel) = lage("lage-route", vec![super::Netzattrappe::antwort(200, CRATE)]);
            let (seite, zertifikate) = aufbauen("lage-route-seite");
            let lage = std::sync::Arc::new(lage);
            let mit = Bedienung::router(Seite::neu(seite.clone(), zertifikate.clone()).mit_lage(std::sync::Arc::new(move || lage.lage())));
            let (status, kopf, koerper) = holen(&mit, Method::GET, "/api/status").await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(wert(&kopf, "content-type"), "application/json; charset=utf-8");
            assert_eq!(wert(&kopf, "cache-control"), "no-store");
            sicherheitskoepfe(&kopf);
            let text = String::from_utf8(koerper).expect("UTF-8");
            let rust = text.replace(&wurzel.to_string_lossy().into_owned(), "@");
            assert!(rust == erwartet(), "{}", abweichung(&rust, &erwartet()));
            let (status, kopf, koerper) = holen(&mit, Method::HEAD, "/api/status").await;
            assert!(status == StatusCode::OK && koerper.is_empty() && wert(&kopf, "content-length") == text.len().to_string());
            let (status, _, koerper) = holen(&mit, Method::GET, "/api/status?x=1").await;
            assert_eq!((status, koerper.len()), (StatusCode::OK, text.len()));
            let ohne = Bedienung::router(Seite::neu(seite, zertifikate));
            let (status, _, koerper) = holen(&ohne, Method::GET, "/api/status").await;
            assert_eq!((status, koerper), (StatusCode::NOT_FOUND, UNBEKANNT.as_bytes().to_vec()));
        }

        #[test]
        fn lage_fuer_liest_alles_unter_der_wurzel_aus_werft_wurzel() {
            let wurzel = crate::fundament::tests::ordner("lage-fuer").join("wurzel");
            pflanzen(&wurzel);
            fs::remove_file(wurzel.join("srv/pruef/projekte/beispiel/Cargo.toml")).expect("kein Paket, kein Netz");
            let ort = Ort::aus(Some("/srv/pruef".into()), None, PathBuf::from(Ort::PROGRAMM)).expect("Ort");
            assert_eq!(ort.wurzel(), Path::new("/"));
            let unbekannt = Ort::aus(Some("/srv/pruef".into()), None, PathBuf::from(Ort::PROGRAMM)).expect("Ort").mit_wurzel(Some("".into()));
            assert_eq!(unbekannt.wurzel(), Path::new("/"), "leer heißt Standard");
            let ort = ort.mit_wurzel(Some(wurzel.clone().into_os_string()));
            assert_eq!(ort.wurzel(), wurzel);
            let text = crate::JsonSchreiber::ZEILE.text(&crate::Lage::fuer(&ort).lage().expect("Lage"));
            assert!(text.contains(r#""kennung": "beispiel""#) && text.contains(r#""kennung": "oelmuehle""#), "{text}");
            assert!(text.contains(&format!(r#""ordner": "{}/srv/pruef/projekte/beispiel""#, wurzel.display())), "{text}");
            assert!(text.contains(r#""teilung": "woche", "budget": 25.0"#) && text.contains(r#""arbeitskopie": ""#), "Projektliste und Kasse kommen aus der Wurzel: {text}");
        }

        #[test]
        fn status_route_antwortet_bei_fehlern_im_fehlerformat_und_lebt_weiter() {
            let (lage, wurzel) = lage("lage-route-fehler", Vec::new());
            fs::remove_file(wurzel.join("proc/loadavg")).expect("loadavg weg");
            let (seite, zertifikate) = aufbauen("lage-route-fehler-seite");
            let lage = std::sync::Arc::new(lage);
            let router = Bedienung::router(Seite::neu(seite, zertifikate).mit_lage(std::sync::Arc::new(move || lage.lage())));
            let laufzeit = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("Laufzeit");
            let ((status, kopf, koerper), protokoll) = crate::fundament::tests::fundament::mitschreiben(|| laufzeit.block_on(holen(&router, Method::GET, "/api/status")));
            assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
            assert_eq!(koerper, NICHT_LESBAR.as_bytes());
            assert_eq!(wert(&kopf, "cache-control"), "no-store");
            assert!(protokoll.contains("loadavg"), "{protokoll}");
            let (status, _, _) = laufzeit.block_on(holen(&router, Method::GET, "/app.js"));
            assert_eq!(status, StatusCode::OK, "die Seite lebt nach dem Fehler weiter");
        }

        mod einlass {
            use std::{
                fs,
                path::PathBuf,
                sync::{
                    Arc,
                    atomic::{AtomicU64, Ordering},
                },
                time::Duration,
            };

            use axum::{
                Router,
                body::Body,
                extract::ConnectInfo,
                http::{HeaderMap, Method, Request, StatusCode},
            };
            use http_body_util::BodyExt;
            use serde_json::Value;
            use tower::ServiceExt;
            use webauthn_rs::prelude::{RequestChallengeResponse, Uuid};

            use super::aufbauen;
            use crate::fundament::tests::{Geraet, fundament::mitschreiben};
            use crate::{Annahme, Bedienung, Client, Einlass, Einstellungen, Herkunft, JsonLeser, JsonWert, Part, Passkeys, Secret, Seite, SeiteBefehl, Sitzungen, Tagebuch, Throttle};

            const OEFFENTLICH: &str = "https://werft.example.org";
            const HEIMNETZ: &str = "192.168.178.50";
            const ANDERE: &str = "192.168.178.51";
            const START: &str = "/api/anmeldung/start";
            const ENDE: &str = "/api/anmeldung/ende";
            const ABMELDEN: &str = "/api/anmeldung/abmelden";
            const JETZT: f64 = 1_000_000.0;
            const BITTE: &str = r#"{"error": {"code": "unauthorized", "message": "Bitte anmelden."}}"#;
            const ABGELEHNT: &str = r#"{"error": {"code": "unauthorized", "message": "Die Anmeldung wurde nicht akzeptiert."}}"#;
            const ATTRIBUTE: &str = "; Path=/; HttpOnly; Secure; SameSite=Strict";

            static ZEIT_SITZUNG: AtomicU64 = AtomicU64::new(0);
            static ZEIT_TICKET: AtomicU64 = AtomicU64::new(0);

            fn zeit_sitzung() -> f64 {
                f64::from_bits(ZEIT_SITZUNG.load(Ordering::SeqCst))
            }

            fn zeit_ticket() -> f64 {
                f64::from_bits(ZEIT_TICKET.load(Ordering::SeqCst))
            }

            fn fest() -> f64 {
                JETZT
            }

            struct Aufbau {
                router: Router,
                passkeys: Passkeys,
                sitzungen: Arc<Sitzungen>,
            }

            fn einstellungen() -> Einstellungen {
                let text = |wert: &str| JsonWert::Text(wert.to_owned());
                let mut einstellungen = Einstellungen::standard();
                einstellungen.mischen(vec![("adresse".into(), text("192.168.178.38")), ("netze".into(), JsonWert::Liste(vec![text("192.168.178.0/24")])), ("oeffentlich".into(), text(OEFFENTLICH))]);
                assert!(einstellungen.broken().is_empty(), "{:?}", einstellungen.broken());
                einstellungen
            }

            fn aufbau(name: &str, mit_webauthn: bool, sperre: Throttle, jetzt: fn() -> f64) -> Aufbau {
                let (seite, zertifikate) = aufbauen(name);
                let wurzel: PathBuf = seite.parent().expect("Wurzel").to_path_buf();
                fs::create_dir_all(wurzel.join("srv/seite")).expect("Ordner");
                let einstellungen = einstellungen();
                let buch = wurzel.join("srv/seite/tagebuch.jsonl");
                let annahme = Annahme::mit(wurzel.clone(), Tagebuch { ziel: Some(buch.clone()), quellen: vec![buch] }, || JETZT);
                let passkeys = Passkeys::an(&wurzel.join("srv/seite/passkeys.json"));
                let sitzungen = Arc::new(Sitzungen::neu());
                let einlass = Einlass::mit(mit_webauthn.then(|| Geraet::webauthn(OEFFENTLICH)), Passkeys::an(&passkeys.datei), Arc::clone(&sitzungen), sperre, jetzt);
                let lage = Arc::new(|| Ok(JsonWert::Tafel(vec![("ok".into(), JsonWert::Text("ja".into()))])));
                let seite = Seite::neu(seite, zertifikate).mit_client(Client::aus(&einstellungen)).mit_annahme(Herkunft::aus(einstellungen), annahme).mit_einlass(einlass).mit_lage(lage);
                Aufbau { router: Bedienung::router(seite), passkeys, sitzungen }
            }

            fn standard(name: &str) -> Aufbau {
                aufbau(name, true, Throttle::new(Einlass::VERSUCHE, Einlass::FENSTER), fest)
            }

            fn mit_passkey(name: &str) -> (Aufbau, Geraet) {
                let aufbau = standard(name);
                let geraet = anlegen(&aufbau);
                (aufbau, geraet)
            }

            fn anlegen(aufbau: &Aufbau) -> Geraet {
                let mut geraet = Geraet::neu();
                aufbau.passkeys.hinzufuegen(Uuid::new_v4(), "Handy", &geraet.passkey(OEFFENTLICH), JETZT).expect("Passkey");
                geraet
            }

            async fn anfrage(aufbau: &Aufbau, methode: Method, pfad: &str, adresse: &str, kopf: &[(&str, &str)], inhalt: &str) -> (StatusCode, HeaderMap, String) {
                let mut anfrage = Request::builder().method(methode).uri(pfad);
                for (name, wert) in kopf {
                    anfrage = anfrage.header(*name, *wert);
                }
                let mut anfrage = anfrage.body(Body::from(inhalt.to_owned())).expect("Anfrage");
                anfrage.extensions_mut().insert(ConnectInfo(std::net::SocketAddr::new(adresse.parse().expect("Adresse"), 50_000)));
                let antwort = aufbau.router.clone().oneshot(anfrage).await.expect("Antwort");
                let (kopf, koerper) = antwort.into_parts();
                (kopf.status, kopf.headers, String::from_utf8(koerper.collect().await.expect("Körper").to_bytes().to_vec()).expect("UTF-8"))
            }

            async fn holen(aufbau: &Aufbau, pfad: &str, cookie: Option<&str>) -> (StatusCode, String) {
                let cookie = cookie.map(|wert| format!("{}={wert}", Sitzungen::COOKIE));
                let kopf: Vec<(&str, &str)> = cookie.as_deref().map(|wert| ("cookie", wert)).into_iter().collect();
                let (status, _, text) = anfrage(aufbau, Method::GET, pfad, HEIMNETZ, &kopf, "").await;
                (status, text)
            }

            async fn senden(aufbau: &Aufbau, pfad: &str, adresse: &str, inhalt: &str, cookie: Option<&str>) -> (StatusCode, HeaderMap, String) {
                let laenge = inhalt.len().to_string();
                let cookie = cookie.map(|wert| format!("{}={wert}", Sitzungen::COOKIE));
                let mut kopf = vec![("origin", OEFFENTLICH), ("content-type", "application/json"), ("content-length", laenge.as_str())];
                if let Some(cookie) = cookie.as_deref() {
                    kopf.push(("cookie", cookie));
                }
                anfrage(aufbau, Method::POST, pfad, adresse, &kopf, inhalt).await
            }

            async fn beginnen(aufbau: &Aufbau, adresse: &str) -> (StatusCode, String) {
                let (status, _, text) = senden(aufbau, START, adresse, "{}", None).await;
                (status, text)
            }

            fn aufgabe(antwort: &str) -> (String, RequestChallengeResponse) {
                let wert: Value = serde_json::from_str(antwort).expect("JSON");
                (wert["ticket"].as_str().expect("Ticket").to_owned(), serde_json::from_value(wert["optionen"].clone()).expect("Optionen"))
            }

            fn beglaubigen(geraet: &mut Geraet, optionen: RequestChallengeResponse) -> String {
                serde_json::to_string(&geraet.bestaetigen(OEFFENTLICH, optionen)).expect("Anmeldedaten")
            }

            async fn beenden(aufbau: &Aufbau, adresse: &str, ticket: &str, anmeldedaten: &str) -> (StatusCode, HeaderMap, String) {
                senden(aufbau, ENDE, adresse, &format!(r#"{{"ticket": "{ticket}", "credential": {anmeldedaten}}}"#), None).await
            }

            async fn anmelden(aufbau: &Aufbau, geraet: &mut Geraet, adresse: &str) -> (StatusCode, HeaderMap, String) {
                let (status, antwort) = beginnen(aufbau, adresse).await;
                assert_eq!(status, StatusCode::OK, "{antwort}");
                let (ticket, optionen) = aufgabe(&antwort);
                let anmeldedaten = beglaubigen(geraet, optionen);
                beenden(aufbau, adresse, &ticket, &anmeldedaten).await
            }

            fn cookie(kopf: &HeaderMap) -> String {
                let alle: Vec<_> = kopf.get_all("set-cookie").iter().collect();
                assert_eq!(alle.len(), 1, "genau ein Cookie: {alle:?}");
                alle[0].to_str().expect("Cookie").to_owned()
            }

            fn token(kopf: &HeaderMap) -> String {
                let text = cookie(kopf);
                let wert = text.strip_prefix(&format!("{}=", Sitzungen::COOKIE)).expect("Name").split(';').next().expect("Wert").to_owned();
                assert!(!wert.is_empty());
                wert
            }

            async fn eingeloggt(aufbau: &Aufbau, geraet: &mut Geraet, adresse: &str) -> String {
                let (status, kopf, text) = anmelden(aufbau, geraet, adresse).await;
                assert_eq!(status, StatusCode::OK, "{text}");
                token(&kopf)
            }

            #[tokio::test]
            async fn die_anmeldung_mit_dem_passkey_setzt_ein_gehaertetes_cookie_und_oeffnet_die_geschuetzten_routen() {
                let (aufbau, mut geraet) = mit_passkey("einlass-erfolg");
                assert_eq!(holen(&aufbau, "/api/status", None).await, (StatusCode::UNAUTHORIZED, BITTE.to_owned()), "Gegenprobe: vorher gesperrt");
                let (status, kopf, text) = anmelden(&aufbau, &mut geraet, HEIMNETZ).await;
                assert_eq!((status, text.as_str()), (StatusCode::OK, r#"{"ok": true}"#));
                let token = token(&kopf);
                assert_eq!(cookie(&kopf), format!("{}={token}{ATTRIBUTE}; Max-Age=43200", Sitzungen::COOKIE));
                assert!(!text.contains(&token), "das Token steht nur im Cookie");
                assert!(aufbau.sitzungen.gueltig(Some(&token), JETZT), "serverseitig gespeichert");
                assert!(aufbau.sitzungen.gueltig(Some(&token), JETZT + Sitzungen::DAUER - 1.0));
                assert!(!aufbau.sitzungen.gueltig(Some(&token), JETZT + Sitzungen::DAUER), "serverseitiger Ablauf");
                assert_eq!(holen(&aufbau, "/api/status", Some(&token)).await, (StatusCode::OK, r#"{"ok": "ja"}"#.to_owned()));
                let (zweite, _, _) = anmelden(&aufbau, &mut geraet, HEIMNETZ).await;
                assert_eq!(zweite, StatusCode::OK, "ein zweiter Durchgang geht, der Zähler des Geräts wird mitgeführt");
            }

            #[tokio::test]
            async fn ohne_sitzung_kommt_nur_durch_was_zur_anmeldung_gehoert() {
                let (aufbau, mut geraet) = mit_passkey("einlass-ohne-sitzung");
                for offen in ["/", "/app.js", "/styles.css", "/manifest.webmanifest", "/sw.js", "/favicon.svg", "/tower-ca.crt", "/irgendeine-seite"] {
                    assert_eq!(holen(&aufbau, offen, None).await.0, StatusCode::OK, "{offen}");
                }
                for geschuetzt in ["/api/status", "/api/live", "/api/bericht/abc", "//api/status", "///api/status", "/api/anmeldung/start", "/api/unbekannt"] {
                    assert_eq!(holen(&aufbau, geschuetzt, None).await, (StatusCode::UNAUTHORIZED, BITTE.to_owned()), "{geschuetzt}");
                }
                for (methode, pfad) in [(Method::HEAD, "/api/status"), (Method::PUT, "/api/status"), (Method::DELETE, "/"), (Method::PATCH, "/app.js")] {
                    let (status, _, _) = anfrage(&aufbau, methode.clone(), pfad, HEIMNETZ, &[], "").await;
                    assert_eq!(status, StatusCode::UNAUTHORIZED, "{methode} {pfad}");
                }
                for pfad in ["/api/aktion", "/api/auftrag", "/api/anmeldung/start/", "/api/anmeldung", "/", "/api/anmeldung/../aktion"] {
                    let (status, _, text) = senden(&aufbau, pfad, HEIMNETZ, "{}", None).await;
                    assert_eq!((status, text.as_str()), (StatusCode::UNAUTHORIZED, BITTE), "POST {pfad}");
                }
                let token = eingeloggt(&aufbau, &mut geraet, HEIMNETZ).await;
                for pfad in ["/api/status", "//api/status", "///api/status"] {
                    assert_eq!(holen(&aufbau, pfad, Some(&token)).await.0, StatusCode::OK, "Gegenprobe mit Sitzung: {pfad}");
                }
                assert_ne!(senden(&aufbau, "/api/aktion", HEIMNETZ, "{}", Some(&token)).await.0, StatusCode::UNAUTHORIZED, "POST mit Sitzung kommt bis zur Annahme");
                let (status, _, _) = anfrage(&aufbau, Method::PUT, "/api/status", HEIMNETZ, &[("cookie", &format!("{}={token}", Sitzungen::COOKIE))], "").await;
                assert_eq!(status, StatusCode::NOT_IMPLEMENTED, "mit Sitzung entscheidet wieder die Seite");
            }

            #[tokio::test]
            async fn eine_gefaelschte_sitzung_hilft_nicht() {
                let (aufbau, mut geraet) = mit_passkey("einlass-gefaelscht");
                let echt = eingeloggt(&aufbau, &mut geraet, HEIMNETZ).await;
                let (fremd, mut fremdes_geraet) = mit_passkey("einlass-gefaelscht-fremd");
                let fremdes_token = eingeloggt(&fremd, &mut fremdes_geraet, HEIMNETZ).await;
                let lang = "a".repeat(10_000);
                for falsch in ["erfunden", "", " ", lang.as_str(), fremdes_token.as_str(), &Secret::digest(&echt), &echt.to_uppercase(), &format!("{echt}x"), &echt[1..]] {
                    assert_eq!(holen(&aufbau, "/api/status", Some(falsch)).await, (StatusCode::UNAUTHORIZED, BITTE.to_owned()), "{:?}", &falsch[..falsch.len().min(12)]);
                }
                let gemischt = format!("a=b; {}=erfunden", Sitzungen::COOKIE);
                let (status, _, _) = anfrage(&aufbau, Method::GET, "/api/status", HEIMNETZ, &[("cookie", &gemischt)], "").await;
                assert_eq!(status, StatusCode::UNAUTHORIZED);
                assert_eq!(holen(&aufbau, "/api/status", Some(&echt)).await.0, StatusCode::OK, "Gegenprobe mit dem echten Token");
                let gemischt = format!("a=b; {}={echt}; c=d", Sitzungen::COOKIE);
                let (status, _, _) = anfrage(&aufbau, Method::GET, "/api/status", HEIMNETZ, &[("cookie", &gemischt)], "").await;
                assert_eq!(status, StatusCode::OK, "Gegenprobe zwischen anderen Cookies");
            }

            #[tokio::test]
            async fn eine_abgelaufene_sitzung_und_ein_abgelaufenes_ticket_werden_abgelehnt() {
                ZEIT_SITZUNG.store(JETZT.to_bits(), Ordering::SeqCst);
                let aufbau = aufbau("einlass-ablauf", true, Throttle::new(Einlass::VERSUCHE, Einlass::FENSTER), zeit_sitzung);
                let mut geraet = anlegen(&aufbau);
                let token = eingeloggt(&aufbau, &mut geraet, HEIMNETZ).await;
                ZEIT_SITZUNG.store((JETZT + Sitzungen::DAUER - 1.0).to_bits(), Ordering::SeqCst);
                assert_eq!(holen(&aufbau, "/api/status", Some(&token)).await.0, StatusCode::OK, "eine Sekunde vor dem Ablauf");
                ZEIT_SITZUNG.store((JETZT + Sitzungen::DAUER).to_bits(), Ordering::SeqCst);
                assert_eq!(holen(&aufbau, "/api/status", Some(&token)).await, (StatusCode::UNAUTHORIZED, BITTE.to_owned()), "zum Ablauf");
                ZEIT_SITZUNG.store(JETZT.to_bits(), Ordering::SeqCst);
                assert_eq!(holen(&aufbau, "/api/status", Some(&token)).await.0, StatusCode::OK, "Gegenprobe: zurück in der Frist gilt sie wieder");

                ZEIT_TICKET.store(JETZT.to_bits(), Ordering::SeqCst);
                let aufbau = aufbau_mit_zeit_ticket();
                let mut geraet = anlegen(&aufbau);
                let (_, antwort) = beginnen(&aufbau, HEIMNETZ).await;
                let (ticket, optionen) = aufgabe(&antwort);
                let anmeldedaten = beglaubigen(&mut geraet, optionen);
                ZEIT_TICKET.store((JETZT + Einlass::FRIST).to_bits(), Ordering::SeqCst);
                let (status, kopf, text) = beenden(&aufbau, HEIMNETZ, &ticket, &anmeldedaten).await;
                assert_eq!((status, text.as_str()), (StatusCode::UNAUTHORIZED, ABGELEHNT));
                assert!(kopf.get("set-cookie").is_none());
                ZEIT_TICKET.store((JETZT + Einlass::FRIST - 1.0).to_bits(), Ordering::SeqCst);
                let (_, antwort) = beginnen(&aufbau, HEIMNETZ).await;
                let (ticket, optionen) = aufgabe(&antwort);
                let anmeldedaten = beglaubigen(&mut geraet, optionen);
                ZEIT_TICKET.store((JETZT + Einlass::FRIST - 1.0 + Einlass::FRIST - 1.0).to_bits(), Ordering::SeqCst);
                assert_eq!(beenden(&aufbau, HEIMNETZ, &ticket, &anmeldedaten).await.0, StatusCode::OK, "Gegenprobe: kurz vor dem Ablauf des Tickets");
            }

            fn aufbau_mit_zeit_ticket() -> Aufbau {
                aufbau("einlass-ticket-ablauf", true, Throttle::new(Einlass::VERSUCHE, Einlass::FENSTER), zeit_ticket)
            }

            #[tokio::test]
            async fn nach_mehreren_fehlversuchen_wird_die_adresse_gesperrt_und_andere_bleiben_frei() {
                let (aufbau, mut geraet) = mit_passkey("einlass-sperre");
                for nummer in 0..Einlass::VERSUCHE {
                    let (status, _, text) = beenden(&aufbau, HEIMNETZ, "erfunden", "{}").await;
                    assert_eq!((status, text.as_str()), (StatusCode::UNAUTHORIZED, ABGELEHNT), "Fehlversuch {nummer}");
                }
                let (status, kopf, text) = beenden(&aufbau, HEIMNETZ, "erfunden", "{}").await;
                assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{text}");
                assert!(text.contains(r#""code": "too_many""#) && text.contains("Sekunden"), "{text}");
                assert!(kopf.get("set-cookie").is_none());
                assert_eq!(beginnen(&aufbau, HEIMNETZ).await.0, StatusCode::TOO_MANY_REQUESTS, "auch der Start ist gesperrt");
                let (status, kopf, _) = anmelden_gesperrt(&aufbau, &mut geraet).await;
                assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "selbst mit dem richtigen Passkey");
                assert!(kopf.get("set-cookie").is_none());
                let (status, _, text) = anmelden(&aufbau, &mut geraet, ANDERE).await;
                assert_eq!(status, StatusCode::OK, "Gegenprobe: eine andere Adresse ist frei, {text}");
            }

            async fn anmelden_gesperrt(aufbau: &Aufbau, geraet: &mut Geraet) -> (StatusCode, HeaderMap, String) {
                let (status, _, text) = senden(aufbau, START, ANDERE, "{}", None).await;
                assert_eq!(status, StatusCode::OK, "{text}");
                let (ticket, optionen) = aufgabe(&text);
                let anmeldedaten = beglaubigen(geraet, optionen);
                beenden(aufbau, HEIMNETZ, &ticket, &anmeldedaten).await
            }

            #[tokio::test]
            async fn weniger_fehlversuche_als_die_grenze_sperren_nicht_und_ein_erfolg_gibt_den_platz_zurueck() {
                let (aufbau, mut geraet) = mit_passkey("einlass-grenze");
                for _ in 0..Einlass::VERSUCHE - 1 {
                    assert_eq!(beenden(&aufbau, HEIMNETZ, "erfunden", "{}").await.0, StatusCode::UNAUTHORIZED);
                }
                assert_eq!(anmelden(&aufbau, &mut geraet, HEIMNETZ).await.0, StatusCode::OK, "der letzte freie Versuch gelingt");
                assert_eq!(anmelden(&aufbau, &mut geraet, HEIMNETZ).await.0, StatusCode::OK, "der Erfolg hat seinen Platz zurückgegeben");
                assert_eq!(beenden(&aufbau, HEIMNETZ, "erfunden", "{}").await.0, StatusCode::UNAUTHORIZED, "der achte Fehlversuch zählt noch");
                assert_eq!(beenden(&aufbau, HEIMNETZ, "erfunden", "{}").await.0, StatusCode::TOO_MANY_REQUESTS, "danach ist die Grenze erreicht");

                let eng = aufbau_eng("einlass-zurueck", 2);
                let mut geraet = anlegen(&eng);
                for nummer in 0..6 {
                    assert_eq!(anmelden(&eng, &mut geraet, HEIMNETZ).await.0, StatusCode::OK, "Anmeldung {nummer}: Erfolge zählen nicht");
                }
                assert_eq!(beginnen(&eng, HEIMNETZ).await.0, StatusCode::OK);
                assert_eq!(beginnen(&eng, HEIMNETZ).await.0, StatusCode::OK);
                assert_eq!(beginnen(&eng, HEIMNETZ).await.0, StatusCode::TOO_MANY_REQUESTS, "Gegenprobe: abgebrochene Anmeldungen zählen");
            }

            fn aufbau_eng(name: &str, grenze: u32) -> Aufbau {
                aufbau(name, true, Throttle::new(grenze, Einlass::FENSTER), fest)
            }

            #[tokio::test]
            async fn die_sperre_endet_nach_dem_fenster() {
                let aufbau = aufbau("einlass-fenster", true, Throttle::new(2, 1), fest);
                for _ in 0..2 {
                    assert_eq!(beenden(&aufbau, HEIMNETZ, "erfunden", "{}").await.0, StatusCode::UNAUTHORIZED);
                }
                assert_eq!(beenden(&aufbau, HEIMNETZ, "erfunden", "{}").await.0, StatusCode::TOO_MANY_REQUESTS, "innerhalb des Fensters gesperrt");
                tokio::time::sleep(Duration::from_millis(1_200)).await;
                assert_eq!(beenden(&aufbau, HEIMNETZ, "erfunden", "{}").await.0, StatusCode::UNAUTHORIZED, "nach dem Fenster wieder normal");
            }

            #[tokio::test]
            async fn falsche_anmeldedaten_ergeben_kein_cookie() {
                let (aufbau, mut geraet) = mit_passkey("einlass-falsch");
                let (_, erste) = beginnen(&aufbau, HEIMNETZ).await;
                let (_, zweite) = beginnen(&aufbau, HEIMNETZ).await;
                let ((erstes_ticket, erste_optionen), (zweites_ticket, _)) = (aufgabe(&erste), aufgabe(&zweite));
                let fuer_das_erste = beglaubigen(&mut geraet, erste_optionen);
                let (status, kopf, text) = beenden(&aufbau, HEIMNETZ, &zweites_ticket, &fuer_das_erste).await;
                assert_eq!((status, text.as_str()), (StatusCode::UNAUTHORIZED, ABGELEHNT), "Antwort auf eine fremde Aufgabe");
                assert!(kopf.get("set-cookie").is_none());
                let (status, kopf, text) = beenden(&aufbau, HEIMNETZ, &erstes_ticket, &fuer_das_erste).await;
                assert_eq!((status, text.as_str()), (StatusCode::OK, r#"{"ok": true}"#), "Gegenprobe: zur richtigen Aufgabe");
                assert!(kopf.get("set-cookie").is_some());

                let (_, antwort) = beginnen(&aufbau, HEIMNETZ).await;
                let (ticket, optionen) = aufgabe(&antwort);
                let mut wert: Value = serde_json::from_str(&beglaubigen(&mut geraet, optionen)).expect("JSON");
                wert["response"]["signature"] = Value::String("AAAA".into());
                let (status, kopf, _) = beenden(&aufbau, HEIMNETZ, &ticket, &wert.to_string()).await;
                assert_eq!(status, StatusCode::UNAUTHORIZED, "verfälschte Signatur");
                assert!(kopf.get("set-cookie").is_none());

                for (name, inhalt) in [("leer", r#", "credential": {}"#), ("ohne", "")] {
                    let (_, antwort) = beginnen(&aufbau, HEIMNETZ).await;
                    let (ticket, _) = aufgabe(&antwort);
                    let inhalt = format!(r#"{{"ticket": "{ticket}"{inhalt}}}"#);
                    let (status, kopf, text) = senden(&aufbau, ENDE, HEIMNETZ, &inhalt, None).await;
                    assert_eq!(status, StatusCode::BAD_REQUEST, "{name}: {text}");
                    assert!(kopf.get("set-cookie").is_none());
                }
            }

            #[tokio::test]
            async fn ein_ticket_gilt_einmal_und_nur_fuer_die_adresse_die_es_geholt_hat() {
                let (aufbau, mut geraet) = mit_passkey("einlass-ticket");
                let (_, antwort) = beginnen(&aufbau, HEIMNETZ).await;
                let (ticket, optionen) = aufgabe(&antwort);
                let anmeldedaten = beglaubigen(&mut geraet, optionen);
                let (status, kopf, _) = beenden(&aufbau, ANDERE, &ticket, &anmeldedaten).await;
                assert_eq!(status, StatusCode::UNAUTHORIZED, "fremde Adresse");
                assert!(kopf.get("set-cookie").is_none());
                let (status, _, _) = beenden(&aufbau, HEIMNETZ, &ticket, &anmeldedaten).await;
                assert_eq!(status, StatusCode::OK, "Gegenprobe: die eigene Adresse darf noch, das Ticket wurde nicht verbraucht");
                let (status, kopf, text) = beenden(&aufbau, HEIMNETZ, &ticket, &anmeldedaten).await;
                assert_eq!((status, text.as_str()), (StatusCode::UNAUTHORIZED, ABGELEHNT), "zweite Benutzung");
                assert!(kopf.get("set-cookie").is_none());
                for falsch in ["", "erfunden", &"0".repeat(64)] {
                    assert_eq!(beenden(&aufbau, HEIMNETZ, falsch, &anmeldedaten).await.0, StatusCode::UNAUTHORIZED, "{falsch:?}");
                }
            }

            #[tokio::test]
            async fn abmelden_beendet_die_sitzung_serverseitig_und_loescht_das_cookie() {
                let (aufbau, mut geraet) = mit_passkey("einlass-abmelden");
                let erste = eingeloggt(&aufbau, &mut geraet, HEIMNETZ).await;
                let zweite = eingeloggt(&aufbau, &mut geraet, HEIMNETZ).await;
                assert_eq!(holen(&aufbau, "/api/status", Some(&erste)).await.0, StatusCode::OK);
                let (status, kopf, text) = senden(&aufbau, ABMELDEN, HEIMNETZ, "{}", Some(&erste)).await;
                assert_eq!((status, text.as_str()), (StatusCode::OK, r#"{"ok": true}"#));
                assert_eq!(cookie(&kopf), format!("{}={ATTRIBUTE}; Max-Age=0", Sitzungen::COOKIE));
                assert_eq!(holen(&aufbau, "/api/status", Some(&erste)).await, (StatusCode::UNAUTHORIZED, BITTE.to_owned()), "das alte Token ist tot");
                assert!(!aufbau.sitzungen.gueltig(Some(&erste), JETZT));
                assert_eq!(holen(&aufbau, "/api/status", Some(&zweite)).await.0, StatusCode::OK, "Gegenprobe: die andere Sitzung bleibt");
                let (status, kopf, _) = senden(&aufbau, ABMELDEN, HEIMNETZ, "{}", None).await;
                assert_eq!(status, StatusCode::OK, "ohne Sitzung ist Abmelden harmlos");
                assert!(cookie(&kopf).ends_with("Max-Age=0"));
                let (status, _, _) = senden(&aufbau, ABMELDEN, HEIMNETZ, "{}", Some("erfunden")).await;
                assert_eq!(status, StatusCode::OK);
                assert_eq!(holen(&aufbau, "/api/status", Some(&zweite)).await.0, StatusCode::OK, "ein erfundenes Token beendet nichts");
            }

            #[tokio::test]
            async fn ohne_passkey_oder_ohne_einrichtung_gibt_es_keine_anmeldung_und_die_sperre_bleibt() {
                let aufbau = standard("einlass-leer");
                for _ in 0..Einlass::VERSUCHE + 3 {
                    let (status, text) = beginnen(&aufbau, HEIMNETZ).await;
                    assert_eq!(status, StatusCode::CONFLICT, "{text}");
                }
                assert_eq!(holen(&aufbau, "/api/status", None).await.0, StatusCode::UNAUTHORIZED);
                let verschlossen = aufbau_ohne_webauthn("einlass-verschlossen");
                let (status, text) = beginnen(&verschlossen, HEIMNETZ).await;
                assert_eq!((status, text.as_str()), (StatusCode::SERVICE_UNAVAILABLE, r#"{"error": {"code": "unavailable", "message": "Die Anmeldung ist nicht eingerichtet."}}"#));
                assert_eq!(holen(&verschlossen, "/api/status", None).await, (StatusCode::UNAUTHORIZED, BITTE.to_owned()), "ohne Passkeys bleibt alles zu");
                assert_eq!(holen(&verschlossen, "/app.js", None).await.0, StatusCode::OK);
            }

            fn aufbau_ohne_webauthn(name: &str) -> Aufbau {
                aufbau(name, false, Throttle::new(Einlass::VERSUCHE, Einlass::FENSTER), fest)
            }

            #[test]
            fn der_betrieb_ohne_oeffentliche_adresse_schliesst_die_anmeldung_statt_sie_offen_zu_lassen() {
                let (seite, _) = aufbauen("einlass-betrieb");
                let wurzel = seite.parent().expect("Wurzel").to_path_buf();
                fs::create_dir_all(wurzel.join("srv/seite")).expect("Ordner");
                let ohne = Einstellungen::standard();
                assert!(ohne.oeffentlich().is_none());
                let (einlass, protokoll) = mitschreiben(|| Einlass::aus(&ohne, Passkeys::an(&wurzel.join("srv/seite/passkeys.json")), Arc::new(Sitzungen::neu())));
                assert!(protokoll.contains("was=passkeys_aus"), "{protokoll}");
                assert!(einlass.broken().is_empty());
                let (antwort, _) = mitschreiben(|| einlass.ausfuehren("anmeldung.start", &JsonWert::Tafel(Vec::new()), HEIMNETZ, None));
                assert_eq!(antwort.expect("Antwort").0.0, StatusCode::SERVICE_UNAVAILABLE);
                let mit = Einlass::aus(&einstellungen(), Passkeys::an(&wurzel.join("srv/seite/passkeys.json")), Arc::new(Sitzungen::neu()));
                let (antwort, _) = mitschreiben(|| mit.ausfuehren("anmeldung.start", &JsonWert::Tafel(Vec::new()), HEIMNETZ, None));
                assert_eq!(antwort.expect("Antwort").0.0, StatusCode::CONFLICT, "Gegenprobe: mit Adresse ist die Anmeldung da, nur ohne Passkey");
                assert_eq!(mit.ausfuehren("anmeldung.gibtsnicht", &JsonWert::Tafel(Vec::new()), HEIMNETZ, None).expect("Antwort").0.0, StatusCode::NOT_FOUND);
            }

            #[test]
            fn die_anmeldung_wird_nur_mit_dem_ausdruecklichen_vergleichswert_abgeschaltet() {
                assert!(SeiteBefehl::anmeldung_gilt(None), "ohne Angabe gilt die Anmeldung");
                for nicht_genau in ["", "1", "ja", "true", "aus", "NUR-VERGLEICHSTEST", " nur-vergleichstest", "nur-vergleichstest "] {
                    assert!(SeiteBefehl::anmeldung_gilt(Some(nicht_genau)), "{nicht_genau:?}");
                }
                assert!(!SeiteBefehl::anmeldung_gilt(Some(SeiteBefehl::OHNE_WERT)), "Gegenprobe: nur der genaue Wert schaltet ab");
            }

            #[test]
            fn das_protokoll_der_anmeldung_enthaelt_weder_token_noch_ticket_noch_anmeldedaten() {
                let (seite, _) = aufbauen("einlass-protokoll");
                let wurzel = seite.parent().expect("Wurzel").to_path_buf();
                fs::create_dir_all(wurzel.join("srv/seite")).expect("Ordner");
                let passkeys = Passkeys::an(&wurzel.join("srv/seite/passkeys.json"));
                let mut geraet = Geraet::neu();
                passkeys.hinzufuegen(Uuid::new_v4(), "Handy", &geraet.passkey(OEFFENTLICH), JETZT).expect("Passkey");
                let sitzungen = Arc::new(Sitzungen::neu());
                let einlass = Einlass::mit(Some(Geraet::webauthn(OEFFENTLICH)), passkeys, Arc::clone(&sitzungen), Throttle::new(Einlass::VERSUCHE, Einlass::FENSTER), fest);
                let leer = JsonWert::Tafel(Vec::new());
                let (start, davor) = mitschreiben(|| einlass.ausfuehren("anmeldung.start", &leer, HEIMNETZ, None));
                let ((_, _, antwort, _), _) = start.expect("Start");
                let (ticket, optionen) = aufgabe(&String::from_utf8(antwort).expect("UTF-8"));
                assert!(davor.contains("was=gestartet") && davor.contains(HEIMNETZ), "{davor}");
                assert!(!davor.contains(&ticket));
                let anmeldedaten = beglaubigen(&mut geraet, optionen);
                let inhalt = JsonLeser::lesen(format!(r#"{{"ticket": "{ticket}", "credential": {anmeldedaten}}}"#).as_bytes()).expect("JSON");
                let (ende, protokoll) = mitschreiben(|| einlass.ausfuehren("anmeldung.ende", &inhalt, HEIMNETZ, None));
                let (_, cookie) = ende.expect("Ende");
                let cookie = cookie.expect("Cookie");
                let token = cookie.strip_prefix("werft_sitzung=").and_then(|rest| rest.split(';').next()).expect("Token");
                assert!(protokoll.contains("was=angemeldet"), "{protokoll}");
                for geheim in [token, ticket.as_str(), anmeldedaten.as_str(), &Secret::digest(token)] {
                    assert!(!protokoll.contains(geheim), "Geheimnis im Protokoll: {protokoll}");
                }
                let (_, abgelehnt) = mitschreiben(|| einlass.ausfuehren("anmeldung.ende", &inhalt, HEIMNETZ, None));
                assert!(abgelehnt.contains("was=abgelehnt") && !abgelehnt.contains(&ticket), "{abgelehnt}");
                let (_, abgemeldet) = mitschreiben(|| einlass.ausfuehren("anmeldung.abmelden", &leer, HEIMNETZ, Some(token)));
                assert!(abgemeldet.contains("was=abgemeldet") && !abgemeldet.contains(token), "{abgemeldet}");
                assert!(!sitzungen.gueltig(Some(token), JETZT), "abgemeldet");
            }
        }

        mod push {
            use std::{fs, path::PathBuf, sync::Arc};

            use axum::http::StatusCode;
            use serde_json::Value;

            use super::{Postfach, aufbauen};
            use crate::fundament::tests::fundament::mitschreiben;
            use crate::{
                Abo, Abos, Annahme, Bedienung, Client, Command, Einlass, Einstellungen, Herkunft, JsonLeser, JsonWert, Part, Passkeys, Push, Secret, Seite, Sitzungen, Tagebuch, Throttle,
                VapidSchluessel,
            };

            const OEFFENTLICH: &str = "https://werft.example.org";
            const HEIMNETZ: &str = "192.168.178.50";
            const JETZT: f64 = 1_000_000.0;
            const SCHLUESSEL: &str = "BGa4N1PI79lboMR_YrwCiCsgp35DRvedt7opHcf0yM3iOBTSoQYqQLwWxAfRKE6tsDnReWmhsImkhDF_DBdkNSU";
            const GEHEIMNIS: &str = "EvcWjEgzr4rbvhfi3yds0A";
            const FCM: &str = "https://fcm.googleapis.com/fcm/send/geheimer-pfad-eins";
            const MOZILLA: &str = "https://updates.push.services.mozilla.com/wpush/v2/geheimer-pfad-zwei";
            const PFADE: [&str; 3] = ["/api/push/schluessel", "/api/push/abonnieren", "/api/push/abmelden"];
            const BITTE: &str = r#"{"error": {"code": "unauthorized", "message": "Bitte anmelden."}}"#;
            const NICHT_EINGERICHTET: &str = r#"{"error": {"code": "unavailable", "message": "Eilmeldungen sind nicht eingerichtet."}}"#;
            const UNGUELTIG: &str = r#"{"error": {"code": "invalid", "message": "Das Abo konnte nicht gelesen werden."}}"#;

            fn fest() -> f64 {
                JETZT
            }

            struct Aufbau {
                post: Postfach,
                sitzungen: Arc<Sitzungen>,
                schluessel: VapidSchluessel,
                abos: Abos,
            }

            fn aufbau(name: &str, mit_einlass: bool, mit_schluessel: bool) -> Aufbau {
                let (seite, zertifikate) = aufbauen(name);
                let wurzel: PathBuf = seite.parent().expect("Wurzel").to_path_buf();
                fs::create_dir_all(wurzel.join("srv/seite")).expect("Ordner");
                let text = |wert: &str| JsonWert::Text(wert.to_owned());
                let mut einstellungen = Einstellungen::standard();
                einstellungen.mischen(vec![("adresse".into(), text("192.168.178.38")), ("netze".into(), JsonWert::Liste(vec![text("192.168.178.0/24")])), ("oeffentlich".into(), text(OEFFENTLICH))]);
                assert!(einstellungen.broken().is_empty(), "{:?}", einstellungen.broken());
                let buch = wurzel.join("srv/seite/tagebuch.jsonl");
                let annahme = Annahme::mit(wurzel.clone(), Tagebuch { ziel: Some(buch.clone()), quellen: vec![buch] }, || JETZT);
                let sitzungen = Arc::new(Sitzungen::neu());
                let schluessel = VapidSchluessel::an(&wurzel.join("srv/seite/vapid.json"));
                if mit_schluessel {
                    schluessel.sicherstellen(JETZT).expect("Schlüssel");
                }
                let abos = Abos::an(&wurzel.join("srv/seite/push.json"));
                let push = Push::mit(VapidSchluessel::an(&schluessel.datei), Abos::an(&abos.datei), Arc::clone(&sitzungen), fest);
                let mut seite = Seite::neu(seite, zertifikate).mit_client(Client::aus(&einstellungen)).mit_annahme(Herkunft::aus(einstellungen), annahme).mit_push(push);
                if mit_einlass {
                    seite =
                        seite.mit_einlass(Einlass::mit(None, Passkeys::an(&wurzel.join("srv/seite/passkeys.json")), Arc::clone(&sitzungen), Throttle::new(Einlass::VERSUCHE, Einlass::FENSTER), fest));
                }
                Aufbau { post: Postfach { router: Bedienung::router(seite), wurzel }, sitzungen, schluessel, abos }
            }

            fn standard(name: &str) -> Aufbau {
                aufbau(name, true, true)
            }

            async fn senden(aufbau: &Aufbau, pfad: &str, inhalt: &str, cookie: Option<&str>) -> (StatusCode, String) {
                let laenge = inhalt.len().to_string();
                let cookie = cookie.map(|token| format!("{}={token}", Sitzungen::COOKIE));
                let mut kopf = vec![("origin", OEFFENTLICH), ("content-type", "application/json"), ("content-length", laenge.as_str())];
                if let Some(cookie) = cookie.as_deref() {
                    kopf.push(("cookie", cookie));
                }
                let (status, _, text) = aufbau.post.roh(pfad, Some(HEIMNETZ), &kopf, inhalt).await;
                (status, text)
            }

            fn abo_json(endpoint: &str, name: &str) -> String {
                let text = |wert: &str| serde_json::to_string(wert).expect("Text");
                format!(r#"{{"endpoint": {}, "expirationTime": null, "keys": {{"p256dh": {}, "auth": {}}}, "name": {}}}"#, text(endpoint), text(SCHLUESSEL), text(GEHEIMNIS), text(name))
            }

            fn json(text: &str) -> Value {
                serde_json::from_str(text).expect("JSON")
            }

            #[tokio::test]
            async fn jede_push_route_verlangt_eine_sitzung_und_mit_sitzung_geht_sie() {
                let aufbau = standard("push-sitzung");
                let sitzung = aufbau.sitzungen.ausstellen(JETZT).expect("Sitzung");
                let abgelaufen = aufbau.sitzungen.ausstellen(JETZT - Sitzungen::DAUER - 1.0).expect("Sitzung");
                for pfad in PFADE {
                    for cookie in [None, Some("erfunden"), Some(""), Some(abgelaufen.as_str())] {
                        assert_eq!(senden(&aufbau, pfad, &abo_json(FCM, "Handy"), cookie).await, (StatusCode::UNAUTHORIZED, BITTE.to_owned()), "{pfad} {cookie:?}");
                    }
                    assert_eq!(senden(&aufbau, pfad, "{}", None).await.0, StatusCode::UNAUTHORIZED, "{pfad}: auch mit leerem Körper zuerst die Anmeldung");
                }
                assert_eq!(aufbau.abos.anzahl(), 0, "ohne Sitzung wurde nichts gespeichert");
                assert_eq!(senden(&aufbau, PFADE[0], "{}", Some(&sitzung)).await.0, StatusCode::OK, "Gegenprobe: mit Sitzung geht der Schlüssel");
                assert_eq!(senden(&aufbau, PFADE[1], &abo_json(FCM, "Handy"), Some(&sitzung)).await.0, StatusCode::OK, "Gegenprobe: mit Sitzung geht das Abonnieren");
                assert_eq!(senden(&aufbau, PFADE[2], &format!(r#"{{"endpoint": "{FCM}"}}"#), Some(&sitzung)).await.0, StatusCode::OK, "Gegenprobe: mit Sitzung geht das Abmelden");
            }

            #[tokio::test]
            async fn auch_ohne_die_schranke_der_seite_prueft_push_die_sitzung_selbst() {
                let aufbau = aufbau("push-eigene-pruefung", false, true);
                for pfad in PFADE {
                    assert_eq!(senden(&aufbau, pfad, &abo_json(FCM, "Handy"), None).await, (StatusCode::UNAUTHORIZED, BITTE.to_owned()), "{pfad}");
                    assert_eq!(senden(&aufbau, pfad, "{}", Some("erfunden")).await.0, StatusCode::UNAUTHORIZED, "{pfad}");
                }
                assert_eq!(aufbau.abos.anzahl(), 0);
                let sitzung = aufbau.sitzungen.ausstellen(JETZT).expect("Sitzung");
                assert_eq!(senden(&aufbau, PFADE[0], "{}", Some(&sitzung)).await.0, StatusCode::OK, "Gegenprobe");
            }

            #[tokio::test]
            async fn der_schluessel_ist_der_oeffentliche_teil_des_vapid_paars() {
                let aufbau = standard("push-schluessel");
                let sitzung = aufbau.sitzungen.ausstellen(JETZT).expect("Sitzung");
                let (status, text) = senden(&aufbau, PFADE[0], "{}", Some(&sitzung)).await;
                assert_eq!(status, StatusCode::OK);
                let antwort = json(&text);
                let oeffentlich = aufbau.schluessel.oeffentlich().expect("öffentlich");
                assert_eq!(antwort["schluessel"].as_str(), Some(oeffentlich.as_str()));
                assert_eq!(Secret::entbase64url(&oeffentlich).map(|bytes| bytes.len()), Some(65));
                assert!(!text.contains(&aufbau.schluessel.privat().expect("privat")), "der private Schlüssel verlässt den Server nie");
                let ohne = aufbau_ohne_schluessel("push-schluessel-fehlt");
                let sitzung = ohne.sitzungen.ausstellen(JETZT).expect("Sitzung");
                assert_eq!(senden(&ohne, PFADE[0], "{}", Some(&sitzung)).await, (StatusCode::SERVICE_UNAVAILABLE, NICHT_EINGERICHTET.to_owned()));
            }

            fn aufbau_ohne_schluessel(name: &str) -> Aufbau {
                aufbau(name, true, false)
            }

            #[tokio::test]
            async fn abonnieren_speichert_je_geraet_und_antwortet_mit_kennung_und_anzahl() {
                let aufbau = standard("push-abonnieren");
                let sitzung = aufbau.sitzungen.ausstellen(JETZT).expect("Sitzung");
                let (status, text) = senden(&aufbau, PFADE[1], &abo_json(FCM, "Handy"), Some(&sitzung)).await;
                assert_eq!((status, text), (StatusCode::OK, format!(r#"{{"ok": true, "geraet": "{}", "anzahl": 1}}"#, Abo::kennung(FCM))));
                let (_, text) = senden(&aufbau, PFADE[1], &abo_json(MOZILLA, "Laptop"), Some(&sitzung)).await;
                assert_eq!(json(&text)["anzahl"], 2);
                let (_, text) = senden(&aufbau, PFADE[1], &abo_json(FCM, "Neues Handy"), Some(&sitzung)).await;
                assert_eq!(json(&text)["anzahl"], 2, "dasselbe Gerät ersetzt seinen Eintrag");
                let alle = aufbau.abos.alle();
                assert_eq!(alle.iter().map(|abo| (abo.name.as_str(), abo.endpoint.as_str())).collect::<Vec<_>>(), [("Neues Handy", FCM), ("Laptop", MOZILLA)]);
            }

            #[tokio::test]
            async fn ungueltige_abos_werden_abgewiesen_und_nichts_wird_gespeichert() {
                let aufbau = standard("push-ungueltig");
                let sitzung = aufbau.sitzungen.ausstellen(JETZT).expect("Sitzung");
                let kaputte = [
                    "{}".to_owned(),
                    r#"{"endpoint": 5, "keys": {}}"#.to_owned(),
                    abo_json("http://fcm.googleapis.com/x", "Handy"),
                    abo_json("https://127.0.0.1/x", "Handy"),
                    abo_json("https://tower.local/x", "Handy"),
                    format!(r#"{{"endpoint": "{FCM}", "keys": {{"p256dh": "kaputt", "auth": "{GEHEIMNIS}"}}}}"#),
                    format!(r#"{{"endpoint": "{FCM}", "keys": {{"p256dh": "{SCHLUESSEL}"}}}}"#),
                    format!(r#"{{"endpoint": "{FCM}", "keys": "nein"}}"#),
                ];
                for inhalt in &kaputte {
                    assert_eq!(senden(&aufbau, PFADE[1], inhalt, Some(&sitzung)).await, (StatusCode::UNPROCESSABLE_ENTITY, UNGUELTIG.to_owned()), "{inhalt}");
                }
                assert_eq!(senden(&aufbau, PFADE[1], "[1]", Some(&sitzung)).await.0, StatusCode::BAD_REQUEST, "ein Array ist kein Abo");
                assert!(!aufbau.abos.datei.exists() || aufbau.abos.anzahl() == 0);
                assert_eq!(senden(&aufbau, PFADE[1], &abo_json(FCM, "Handy"), Some(&sitzung)).await.0, StatusCode::OK, "Gegenprobe: das gültige Abo geht");
            }

            #[tokio::test]
            async fn ohne_eingerichteten_schluessel_gibt_es_kein_abo() {
                let aufbau = aufbau_ohne_schluessel("push-ohne-schluessel");
                let sitzung = aufbau.sitzungen.ausstellen(JETZT).expect("Sitzung");
                assert_eq!(senden(&aufbau, PFADE[1], &abo_json(FCM, "Handy"), Some(&sitzung)).await, (StatusCode::SERVICE_UNAVAILABLE, NICHT_EINGERICHTET.to_owned()));
                assert!(!aufbau.abos.datei.exists());
            }

            #[tokio::test]
            async fn mehr_als_32_geraete_werden_abgewiesen_ein_vorhandenes_darf_erneuern() {
                let aufbau = standard("push-grenze");
                let sitzung = aufbau.sitzungen.ausstellen(JETZT).expect("Sitzung");
                for nummer in 0..Abos::GRENZE {
                    let endpunkt = format!("https://fcm.googleapis.com/fcm/send/g{nummer}");
                    assert_eq!(senden(&aufbau, PFADE[1], &abo_json(&endpunkt, "Gerät"), Some(&sitzung)).await.0, StatusCode::OK, "{nummer}");
                }
                let (status, text) = senden(&aufbau, PFADE[1], &abo_json("https://fcm.googleapis.com/fcm/send/zuviel", "Gerät"), Some(&sitzung)).await;
                assert_eq!((status, text.contains("zu viele Geräte")), (StatusCode::CONFLICT, true), "{text}");
                assert_eq!(aufbau.abos.anzahl(), Abos::GRENZE);
                assert_eq!(senden(&aufbau, PFADE[1], &abo_json("https://fcm.googleapis.com/fcm/send/g5", "Erneuert"), Some(&sitzung)).await.0, StatusCode::OK);
            }

            #[tokio::test]
            async fn abmelden_entfernt_nur_das_genannte_geraet() {
                let aufbau = standard("push-abmelden");
                let sitzung = aufbau.sitzungen.ausstellen(JETZT).expect("Sitzung");
                for (endpunkt, name) in [(FCM, "Handy"), (MOZILLA, "Laptop")] {
                    senden(&aufbau, PFADE[1], &abo_json(endpunkt, name), Some(&sitzung)).await;
                }
                let weg = |endpunkt: &str| format!(r#"{{"endpoint": "{endpunkt}"}}"#);
                assert_eq!(senden(&aufbau, PFADE[2], &weg(FCM), Some(&sitzung)).await, (StatusCode::OK, r#"{"ok": true, "entfernt": true}"#.to_owned()));
                assert_eq!(aufbau.abos.alle().iter().map(|abo| abo.name.as_str()).collect::<Vec<_>>(), ["Laptop"]);
                assert_eq!(senden(&aufbau, PFADE[2], &weg(FCM), Some(&sitzung)).await, (StatusCode::OK, r#"{"ok": true, "entfernt": false}"#.to_owned()), "ein zweites Mal ist harmlos");
                for ohne in ["{}", r#"{"endpoint": ""}"#, r#"{"endpoint": 5}"#] {
                    assert_eq!(senden(&aufbau, PFADE[2], ohne, Some(&sitzung)).await, (StatusCode::UNPROCESSABLE_ENTITY, UNGUELTIG.to_owned()), "{ohne}");
                }
                assert_eq!(aufbau.abos.anzahl(), 1, "Gegenprobe: das andere Gerät bleibt");
            }

            #[tokio::test]
            async fn fremde_herkunft_kommt_nicht_bis_zu_den_abos_und_ohne_push_antwortet_die_seite_mit_501() {
                let aufbau = standard("push-herkunft");
                let sitzung = aufbau.sitzungen.ausstellen(JETZT).expect("Sitzung");
                let inhalt = abo_json(FCM, "Handy");
                let laenge = inhalt.len().to_string();
                let cookie = format!("{}={sitzung}", Sitzungen::COOKIE);
                let boese = [("origin", "https://boese.example"), ("content-type", "application/json"), ("content-length", laenge.as_str()), ("cookie", cookie.as_str())];
                assert_eq!(aufbau.post.roh(PFADE[1], Some(HEIMNETZ), &boese, &inhalt).await.0, StatusCode::FORBIDDEN);
                assert_eq!(aufbau.abos.anzahl(), 0);
                let gut = [("origin", OEFFENTLICH), ("content-type", "application/json"), ("content-length", laenge.as_str()), ("cookie", cookie.as_str())];
                assert_eq!(aufbau.post.roh(PFADE[1], Some("8.8.8.8"), &gut, &inhalt).await.0, StatusCode::FORBIDDEN, "fremdes Netz");
                assert_eq!(aufbau.post.roh(PFADE[1], Some(HEIMNETZ), &gut, &inhalt).await.0, StatusCode::OK, "Gegenprobe");
                let ohne = super::annahme("push-ohne");
                for pfad in PFADE {
                    assert_eq!(ohne.senden(pfad, "{}").await.0, StatusCode::NOT_IMPLEMENTED, "{pfad}");
                }
            }

            #[test]
            fn das_protokoll_nennt_geraet_und_rechner_aber_nie_endpunkt_schluessel_oder_sitzung() {
                let aufbau_ordner = crate::fundament::tests::ordner("push-protokoll");
                let sitzungen = Arc::new(Sitzungen::neu());
                let schluessel = VapidSchluessel::an(&aufbau_ordner.join("vapid.json"));
                schluessel.sicherstellen(JETZT).expect("Schlüssel");
                let push = Push::mit(VapidSchluessel::an(&schluessel.datei), Abos::an(&aufbau_ordner.join("push.json")), Arc::clone(&sitzungen), fest);
                let token = sitzungen.ausstellen(JETZT).expect("Sitzung");
                let daten = JsonLeser::lesen(abo_json(FCM, "Handy").as_bytes()).expect("JSON");
                let (antwort, protokoll) = mitschreiben(|| {
                    push.ausfuehren("push.abonnieren", &daten, Some(&token)).expect("Antwort");
                    push.ausfuehren("push.abonnieren", &daten, Some("erfunden")).expect("Antwort");
                    push.ausfuehren("push.abmelden", &daten, Some(&token)).expect("Antwort")
                });
                assert_eq!(antwort.0, StatusCode::OK);
                assert!(protokoll.contains("was=abonniert") && protokoll.contains("fcm.googleapis.com") && protokoll.contains("was=abgelehnt") && protokoll.contains("was=entfernt"), "{protokoll}");
                for geheim in ["geheimer-pfad", FCM, SCHLUESSEL, GEHEIMNIS, token.as_str(), schluessel.privat().expect("privat").as_str()] {
                    assert!(!protokoll.contains(geheim), "{geheim} steht im Protokoll: {protokoll}");
                }
            }

            #[test]
            fn die_befehle_folgen_dem_schema_und_kollidieren_nicht() {
                assert_eq!(Push::BEFEHLE.len(), 3);
                for (pfad, befehl) in Push::BEFEHLE {
                    assert!(Command::named(befehl) && pfad.starts_with("/api/push/"), "{pfad} {befehl}");
                    assert_eq!(Push::befehl(pfad), Some(*befehl));
                    assert!(Annahme::befehl(pfad).is_none() && crate::Registrierung::befehl(pfad).is_none() && Einlass::befehl(pfad).is_none(), "{pfad} gehört einem anderen");
                }
                for (soll, ist) in ["push.schluessel", "push.abonnieren", "push.abmelden"].into_iter().zip(Push::BEFEHLE) {
                    assert_eq!(soll, ist.1);
                }
                assert_eq!(Push::befehl("/api/push"), None);
                let aufbau = crate::fundament::tests::ordner("push-unbekannt");
                let push = Push::mit(VapidSchluessel::an(&aufbau.join("v.json")), Abos::an(&aufbau.join("p.json")), Arc::new(Sitzungen::neu()), fest);
                let sitzung = push.sitzungen.ausstellen(JETZT).expect("Sitzung");
                assert_eq!(push.ausfuehren("push.gibtsnicht", &JsonWert::Tafel(Vec::new()), Some(&sitzung)).expect("Antwort").0, StatusCode::NOT_FOUND);
            }

            #[test]
            fn die_regeln_von_push_und_seite_melden_kaputte_speicher() {
                let gut = standard_ohne_pruefung("push-regeln");
                assert!(gut.broken().is_empty());
                let fremd = |datei: &str| crate::fundament::tests::ordner("push-regeln-fremd").join(datei);
                let kaputt = Push::mit(VapidSchluessel::an(&fremd("fehlt/v.json")), Abos::an(&fremd("fehlt/p.json")), Arc::new(Sitzungen::neu()), fest);
                assert_eq!(kaputt.broken(), vec!["Der VAPID-Schlüssel-Speicher ist gültig", "Der Speicher der Abos ist gültig"]);
                let (seite, zertifikate) = aufbauen("push-regeln-seite");
                let seite = Seite::neu(seite, zertifikate).mit_push(kaputt);
                assert_eq!(seite.broken(), vec!["Die Eilmeldungen sind gültig"]);
            }

            fn standard_ohne_pruefung(name: &str) -> Push {
                let ordner = crate::fundament::tests::ordner(name);
                Push::mit(VapidSchluessel::an(&ordner.join("v.json")), Abos::an(&ordner.join("p.json")), Arc::new(Sitzungen::neu()), fest)
            }
        }

        mod passkeys {
            use std::{
                fs,
                path::PathBuf,
                sync::{
                    Arc,
                    atomic::{AtomicU64, Ordering},
                },
            };

            use axum::http::StatusCode;
            use serde_json::Value;
            use webauthn_rs::prelude::CreationChallengeResponse;

            use super::{Postfach, aufbauen};
            use crate::fundament::tests::{Geraet, fundament::mitschreiben};
            use crate::{Annahme, Bedienung, Client, Command, Einstellungen, Herkunft, JsonLeser, JsonWert, Part, PasskeyBefehl, Passkeys, Registrierung, Seite, Sitzungen, Tagebuch, Werft};

            const OEFFENTLICH: &str = "https://werft.example.org";
            const HEIMNETZ: &str = "192.168.178.50";
            const START: &str = "/api/anmeldung/registrieren/start";
            const ENDE: &str = "/api/anmeldung/registrieren/ende";
            const JETZT: f64 = 1_000_000.0;
            const UNGUELTIG: &str = r#"{"error": {"code": "unauthorized", "message": "Code oder Sitzung fehlt oder ist ungültig."}}"#;

            static ZEIT: AtomicU64 = AtomicU64::new(0);

            fn zeit() -> f64 {
                f64::from_bits(ZEIT.load(Ordering::SeqCst))
            }

            struct Aufbau {
                post: Postfach,
                passkeys: Passkeys,
                sitzungen: Arc<Sitzungen>,
            }

            fn aufbau(name: &str, zusatz: Vec<(String, JsonWert)>, jetzt: fn() -> f64) -> Aufbau {
                let (seite, zertifikate) = aufbauen(name);
                let wurzel: PathBuf = seite.parent().expect("Wurzel").to_path_buf();
                fs::create_dir_all(wurzel.join("srv/seite")).expect("Ordner");
                let text = |wert: &str| JsonWert::Text(wert.to_owned());
                let mut einstellungen = Einstellungen::standard();
                einstellungen.mischen(vec![("adresse".into(), text("192.168.178.38")), ("netze".into(), JsonWert::Liste(vec![text("192.168.178.0/24")])), ("oeffentlich".into(), text(OEFFENTLICH))]);
                einstellungen.mischen(zusatz);
                assert!(einstellungen.broken().is_empty(), "{:?}", einstellungen.broken());
                let buch = wurzel.join("srv/seite/tagebuch.jsonl");
                let annahme = Annahme::mit(wurzel.clone(), Tagebuch { ziel: Some(buch.clone()), quellen: vec![buch] }, || JETZT);
                let passkeys = Passkeys::an(&wurzel.join("srv/seite/passkeys.json"));
                let sitzungen = Arc::new(Sitzungen::neu());
                let registrierung = Registrierung::mit(Geraet::webauthn(OEFFENTLICH), Passkeys::an(&passkeys.datei), Arc::clone(&sitzungen), jetzt);
                let seite = Seite::neu(seite, zertifikate).mit_client(Client::aus(&einstellungen)).mit_annahme(Herkunft::aus(einstellungen), annahme).mit_registrierung(registrierung);
                Aufbau { post: Postfach { router: Bedienung::router(seite), wurzel }, passkeys, sitzungen }
            }

            fn fest() -> f64 {
                JETZT
            }

            fn standard(name: &str) -> Aufbau {
                aufbau(name, Vec::new(), fest)
            }

            async fn senden(aufbau: &Aufbau, pfad: &str, inhalt: &str, cookie: Option<&str>) -> (StatusCode, String) {
                let laenge = inhalt.len().to_string();
                let cookie = cookie.map(|token| format!("{}={token}", Sitzungen::COOKIE));
                let mut kopf = vec![("origin", OEFFENTLICH), ("content-type", "application/json"), ("content-length", laenge.as_str())];
                if let Some(cookie) = cookie.as_deref() {
                    kopf.push(("cookie", cookie));
                }
                let (status, _, text) = aufbau.post.roh(pfad, Some(HEIMNETZ), &kopf, inhalt).await;
                (status, text)
            }

            async fn starten(aufbau: &Aufbau, code: &str, cookie: Option<&str>) -> (StatusCode, String) {
                senden(aufbau, START, &format!(r#"{{"code": "{code}", "name": "Handy"}}"#), cookie).await
            }

            fn optionen(antwort: &str) -> (String, CreationChallengeResponse, Value) {
                let wert: Value = serde_json::from_str(antwort).expect("JSON");
                let ticket = wert["ticket"].as_str().expect("Ticket").to_owned();
                (ticket, serde_json::from_value(wert["optionen"].clone()).expect("Optionen"), wert["optionen"].clone())
            }

            async fn registrieren(aufbau: &Aufbau, geraet: &mut Geraet, code: &str, cookie: Option<&str>) -> (StatusCode, String) {
                let (status, antwort) = starten(aufbau, code, cookie).await;
                assert_eq!(status, StatusCode::OK, "{antwort}");
                let (ticket, optionen, _) = optionen(&antwort);
                let anmeldedaten = serde_json::to_string(&geraet.beglaubigen(OEFFENTLICH, optionen)).expect("Anmeldedaten");
                senden(aufbau, ENDE, &format!(r#"{{"ticket": "{ticket}", "credential": {anmeldedaten}}}"#), cookie).await
            }

            fn code(aufbau: &Aufbau) -> String {
                let mut aus = Vec::new();
                assert_eq!(PasskeyBefehl::ausstellen(&aufbau.passkeys, JETZT, &mut aus), Ok(0));
                let text = String::from_utf8(aus).expect("UTF-8");
                text.split("Passkey: ").nth(1).and_then(|rest| rest.split_whitespace().next()).expect("Code in der Ausgabe").to_owned()
            }

            #[tokio::test]
            async fn der_erste_passkey_geht_nur_mit_dem_code_aus_dem_terminal() {
                let aufbau = standard("passkey-erster");
                for code in ["", "AAAAA-AAAAA", "x"] {
                    assert_eq!(starten(&aufbau, code, None).await, (StatusCode::UNAUTHORIZED, UNGUELTIG.to_owned()), "{code:?}");
                }
                assert_eq!(senden(&aufbau, START, "{}", None).await, (StatusCode::UNAUTHORIZED, UNGUELTIG.to_owned()), "ohne Code");
                assert_eq!(aufbau.passkeys.anzahl(), 0);
                let code = code(&aufbau);
                let mut geraet = Geraet::neu();
                let (status, antwort) = registrieren(&aufbau, &mut geraet, &code, None).await;
                assert_eq!((status, antwort.as_str()), (StatusCode::OK, r#"{"ok": true, "anzahl": 1}"#));
                assert_eq!(aufbau.passkeys.anzahl(), 1);
                assert_eq!(aufbau.passkeys.alle().len(), 1);
            }

            #[tokio::test]
            async fn der_code_gilt_nur_einmal_auch_wenn_die_registrierung_nicht_zu_ende_geht() {
                let aufbau = standard("passkey-code-einmal");
                let code = code(&aufbau);
                let (status, _) = starten(&aufbau, &code, None).await;
                assert_eq!(status, StatusCode::OK);
                assert_eq!(starten(&aufbau, &code, None).await, (StatusCode::UNAUTHORIZED, UNGUELTIG.to_owned()), "zweiter Start mit demselben Code");
                assert_eq!(aufbau.passkeys.anzahl(), 0, "ohne Ende wird nichts gespeichert");
            }

            #[tokio::test]
            async fn ein_abgelaufener_code_wird_abgelehnt() {
                let aufbau = standard("passkey-code-abgelaufen");
                let mut aus = Vec::new();
                PasskeyBefehl::ausstellen(&aufbau.passkeys, JETZT - Passkeys::CODE_FRIST - 1.0, &mut aus).expect("Code");
                let text = String::from_utf8(aus).expect("UTF-8");
                let alt = text.split("Passkey: ").nth(1).and_then(|rest| rest.split_whitespace().next()).expect("Code").to_owned();
                assert_eq!(starten(&aufbau, &alt, None).await, (StatusCode::UNAUTHORIZED, UNGUELTIG.to_owned()));
                let gegenprobe = standard("passkey-code-frisch");
                let frisch = code(&gegenprobe);
                assert_eq!(starten(&gegenprobe, &frisch, None).await.0, StatusCode::OK);
            }

            #[tokio::test]
            async fn weitere_passkeys_gehen_nur_mit_gueltiger_sitzung_und_ein_code_hilft_nicht() {
                let aufbau = standard("passkey-weitere");
                let mut geraet = Geraet::neu();
                let erster = code(&aufbau);
                assert_eq!(registrieren(&aufbau, &mut geraet, &erster, None).await.0, StatusCode::OK);
                assert!(PasskeyBefehl::ausstellen(&aufbau.passkeys, JETZT, &mut Vec::new()).is_err(), "kein Code, wenn es schon einen Passkey gibt");
                let eingeschleust = aufbau.passkeys.ausstellen(JETZT).expect("Code");
                assert_eq!(starten(&aufbau, &eingeschleust, None).await, (StatusCode::UNAUTHORIZED, UNGUELTIG.to_owned()), "Code allein reicht nicht");
                assert_eq!(starten(&aufbau, &eingeschleust, Some("erfunden")).await, (StatusCode::UNAUTHORIZED, UNGUELTIG.to_owned()), "erfundene Sitzung");
                assert_eq!(aufbau.passkeys.anzahl(), 1);
                let sitzung = aufbau.sitzungen.ausstellen(JETZT).expect("Sitzung");
                let (status, antwort) = registrieren(&aufbau, &mut geraet, "", Some(&sitzung)).await;
                assert_eq!((status, antwort.as_str()), (StatusCode::OK, r#"{"ok": true, "anzahl": 2}"#));
                assert_eq!(aufbau.passkeys.anzahl(), 2);
            }

            #[tokio::test]
            async fn das_ende_einer_weiteren_registrierung_verlangt_die_sitzung_noch_einmal() {
                let aufbau = standard("passkey-ende-sitzung");
                let mut geraet = Geraet::neu();
                let erster = code(&aufbau);
                assert_eq!(registrierung_ende(&aufbau, &mut geraet, &erster, None, None).await.0, StatusCode::OK);
                let sitzung = aufbau.sitzungen.ausstellen(JETZT).expect("Sitzung");
                let (status, _) = registrierung_ende(&aufbau, &mut geraet, "", Some(&sitzung), None).await;
                assert_eq!(status, StatusCode::UNAUTHORIZED, "Ende ohne Sitzung");
                assert_eq!(aufbau.passkeys.anzahl(), 1);
                let (status, _) = registrierung_ende(&aufbau, &mut geraet, "", Some(&sitzung), Some(&sitzung)).await;
                assert_eq!(status, StatusCode::OK, "Gegenprobe mit Sitzung");
                assert_eq!(aufbau.passkeys.anzahl(), 2);
            }

            async fn registrierung_ende(aufbau: &Aufbau, geraet: &mut Geraet, code: &str, start: Option<&str>, ende: Option<&str>) -> (StatusCode, String) {
                let (status, antwort) = starten(aufbau, code, start).await;
                assert_eq!(status, StatusCode::OK, "{antwort}");
                let (ticket, optionen, _) = optionen(&antwort);
                let anmeldedaten = serde_json::to_string(&geraet.beglaubigen(OEFFENTLICH, optionen)).expect("Anmeldedaten");
                senden(aufbau, ENDE, &format!(r#"{{"ticket": "{ticket}", "credential": {anmeldedaten}}}"#), ende).await
            }

            #[tokio::test]
            async fn schon_registrierte_passkeys_werden_vom_geraet_ausgeschlossen() {
                let aufbau = standard("passkey-ausschluss");
                let mut geraet = Geraet::neu();
                let erster = code(&aufbau);
                assert_eq!(registrieren(&aufbau, &mut geraet, &erster, None).await.0, StatusCode::OK);
                let sitzung = aufbau.sitzungen.ausstellen(JETZT).expect("Sitzung");
                let (_, antwort) = starten(&aufbau, "", Some(&sitzung)).await;
                let (_, _, roh) = optionen(&antwort);
                assert_eq!(roh["publicKey"]["excludeCredentials"].as_array().map(Vec::len), Some(1), "{roh}");
            }

            #[tokio::test]
            async fn ein_ticket_gilt_einmal_und_nur_wenn_es_echt_ist() {
                let aufbau = standard("passkey-ticket");
                let mut geraet = Geraet::neu();
                let code = code(&aufbau);
                let (_, antwort) = starten(&aufbau, &code, None).await;
                let (ticket, optionen, _) = optionen(&antwort);
                let anmeldedaten = serde_json::to_string(&geraet.beglaubigen(OEFFENTLICH, optionen)).expect("Anmeldedaten");
                for falsch in ["", "erfunden", &"0".repeat(64)] {
                    let inhalt = format!(r#"{{"ticket": "{falsch}", "credential": {anmeldedaten}}}"#);
                    assert_eq!(senden(&aufbau, ENDE, &inhalt, None).await, (StatusCode::UNAUTHORIZED, UNGUELTIG.to_owned()), "{falsch:?}");
                }
                let inhalt = format!(r#"{{"ticket": "{ticket}", "credential": {anmeldedaten}}}"#);
                assert_eq!(senden(&aufbau, ENDE, &inhalt, None).await.0, StatusCode::OK, "Gegenprobe mit dem echten Ticket");
                assert_eq!(senden(&aufbau, ENDE, &inhalt, None).await, (StatusCode::UNAUTHORIZED, UNGUELTIG.to_owned()), "zweite Benutzung");
                assert_eq!(aufbau.passkeys.anzahl(), 1);
            }

            #[tokio::test]
            async fn ein_abgelaufenes_ticket_wird_abgelehnt() {
                ZEIT.store(JETZT.to_bits(), Ordering::SeqCst);
                let aufbau = aufbau("passkey-ticket-ablauf", Vec::new(), zeit);
                let mut geraet = Geraet::neu();
                let code = code(&aufbau);
                let (_, antwort) = starten(&aufbau, &code, None).await;
                let (ticket, optionen, _) = optionen(&antwort);
                let anmeldedaten = serde_json::to_string(&geraet.beglaubigen(OEFFENTLICH, optionen)).expect("Anmeldedaten");
                ZEIT.store((JETZT + Registrierung::FRIST).to_bits(), Ordering::SeqCst);
                let inhalt = format!(r#"{{"ticket": "{ticket}", "credential": {anmeldedaten}}}"#);
                assert_eq!(senden(&aufbau, ENDE, &inhalt, None).await, (StatusCode::UNAUTHORIZED, UNGUELTIG.to_owned()));
                assert_eq!(aufbau.passkeys.anzahl(), 0);
            }

            #[tokio::test]
            async fn falsche_oder_fremde_anmeldedaten_werden_abgelehnt_und_das_ticket_ist_danach_verbraucht() {
                let aufbau = standard("passkey-fremd");
                let mut geraet = Geraet::neu();
                let code = code(&aufbau);
                let (_, erste) = starten(&aufbau, &code, None).await;
                let (ticket, _, _) = optionen(&erste);
                let (status, antwort) = senden(&aufbau, ENDE, &format!(r#"{{"ticket": "{ticket}", "credential": {{"id": 5}}}}"#), None).await;
                assert_eq!((status, antwort.contains(r#""code": "invalid""#)), (StatusCode::BAD_REQUEST, true), "{antwort}");
                assert_eq!(senden(&aufbau, ENDE, &format!(r#"{{"ticket": "{ticket}"}}"#), None).await.0, StatusCode::UNAUTHORIZED, "Ticket verbraucht");
                let zweiter_code = aufbau.passkeys.ausstellen(JETZT).expect("Code");
                let (_, andere) = starten(&aufbau, &zweiter_code, None).await;
                let (ticket_b, _, _) = optionen(&andere);
                let (_, optionen_a, _) = optionen(&erste);
                let fremd = serde_json::to_string(&geraet.beglaubigen(OEFFENTLICH, optionen_a)).expect("Anmeldedaten");
                let (status, antwort) = senden(&aufbau, ENDE, &format!(r#"{{"ticket": "{ticket_b}", "credential": {fremd}}}"#), None).await;
                assert_eq!((status, antwort.contains("nicht akzeptiert")), (StatusCode::BAD_REQUEST, true), "Anmeldedaten einer anderen Herausforderung: {antwort}");
                assert_eq!(aufbau.passkeys.anzahl(), 0);
            }

            #[tokio::test]
            async fn anmeldedaten_fuer_eine_andere_herkunft_werden_abgelehnt() {
                let aufbau = standard("passkey-herkunft");
                let mut geraet = Geraet::neu();
                let code = code(&aufbau);
                let (_, antwort) = starten(&aufbau, &code, None).await;
                let (ticket, optionen, _) = optionen(&antwort);
                let boese = serde_json::to_string(&geraet.beglaubigen("https://boese.werft.example.org", optionen)).expect("Anmeldedaten");
                let (status, _) = senden(&aufbau, ENDE, &format!(r#"{{"ticket": "{ticket}", "credential": {boese}}}"#), None).await;
                assert_eq!(status, StatusCode::BAD_REQUEST);
                assert_eq!(aufbau.passkeys.anzahl(), 0);
            }

            #[tokio::test]
            async fn fremde_herkunft_und_fremdes_netz_kommen_nicht_bis_zum_code() {
                let aufbau = standard("passkey-vorpruefung");
                let code = code(&aufbau);
                let inhalt = format!(r#"{{"code": "{code}"}}"#);
                let laenge = inhalt.len().to_string();
                let boese = [("origin", "https://boese.example"), ("content-type", "application/json"), ("content-length", laenge.as_str())];
                assert_eq!(aufbau.post.roh(START, Some(HEIMNETZ), &boese, &inhalt).await.0, StatusCode::FORBIDDEN);
                let gut = [("origin", OEFFENTLICH), ("content-type", "application/json"), ("content-length", laenge.as_str())];
                assert_eq!(aufbau.post.roh(START, Some("8.8.8.8"), &gut, &inhalt).await.0, StatusCode::FORBIDDEN);
                assert_eq!(starten(&aufbau, &code, None).await.0, StatusCode::OK, "der Code war nicht verbraucht");
            }

            #[tokio::test]
            async fn ohne_registrierung_antwortet_die_seite_mit_501() {
                let post = super::annahme("passkey-ohne");
                assert_eq!(post.senden(START, r#"{"code": "x"}"#).await.0, StatusCode::NOT_IMPLEMENTED);
                assert_eq!(post.senden(ENDE, r#"{"ticket": "x"}"#).await.0, StatusCode::NOT_IMPLEMENTED);
            }

            #[test]
            fn code_und_ticket_stehen_nie_im_protokoll() {
                let aufbau = standard("passkey-protokoll");
                let code = code(&aufbau);
                let registrierung = Registrierung::mit(Geraet::webauthn(OEFFENTLICH), Passkeys::an(&aufbau.passkeys.datei), Arc::clone(&aufbau.sitzungen), fest);
                let daten = |code: &str| JsonLeser::lesen(format!(r#"{{"code": "{code}", "name": "Handy"}}"#).as_bytes()).expect("JSON");
                let ((ticket, abgelehnt), protokoll) = mitschreiben(|| {
                    let abgelehnt = registrierung.ausfuehren("anmeldung.registrieren_start", &daten("ZZZZZZZZZZ"), None).expect("Antwort").0;
                    let (_, _, koerper, _) = registrierung.ausfuehren("anmeldung.registrieren_start", &daten(&code), None).expect("Antwort");
                    (optionen(&String::from_utf8(koerper).expect("UTF-8")).0, abgelehnt)
                });
                assert_eq!(abgelehnt, StatusCode::UNAUTHORIZED);
                assert!(protokoll.contains("abgelehnt") && protokoll.contains("gestartet"), "{protokoll}");
                assert!(!protokoll.contains(&code) && !protokoll.contains(&ticket) && !protokoll.contains("ZZZZZZZZZZ"), "{protokoll}");
            }

            #[test]
            fn die_befehle_der_registrierung_folgen_dem_schema_und_kollidieren_nicht() {
                for (pfad, befehl) in Registrierung::BEFEHLE {
                    assert!(Command::named(befehl) && pfad.starts_with("/api/anmeldung/"), "{pfad} {befehl}");
                    assert_eq!(Registrierung::befehl(pfad), Some(*befehl));
                    assert!(Annahme::befehl(pfad).is_none(), "{pfad} gehört der Annahme");
                }
                assert_eq!(Registrierung::befehl("/api/anmeldung/registrieren"), None);
                assert!(Registrierung::BEFEHLE.iter().any(|(_, befehl)| *befehl == "anmeldung.registrieren_start"));
                assert!(Registrierung::BEFEHLE.iter().any(|(_, befehl)| *befehl == "anmeldung.registrieren_ende"));
            }

            #[test]
            fn webauthn_entsteht_aus_oeffentlicher_adresse_und_relying_party_id() {
                let bauen = |zusatz: Vec<(String, JsonWert)>| {
                    let mut einstellungen = Einstellungen::standard();
                    einstellungen.mischen(zusatz);
                    assert!(einstellungen.broken().is_empty(), "{:?}", einstellungen.broken());
                    let ordner = crate::fundament::tests::ordner("passkey-aus");
                    Registrierung::aus(&einstellungen, Passkeys::an(&ordner.join("passkeys.json")), Arc::new(Sitzungen::neu()))
                };
                let text = |wert: &str| JsonWert::Text(wert.to_owned());
                let fehler = bauen(Vec::new()).err().expect("ohne öffentliche Adresse");
                assert!(fehler.contains("öffentliche Adresse"), "{fehler}");
                assert!(bauen(vec![("oeffentlich".into(), text(OEFFENTLICH))]).is_ok());
                assert!(bauen(vec![("oeffentlich".into(), text(OEFFENTLICH)), ("rp_id".into(), text("example.org"))]).is_ok(), "übergeordnete Domain");
                let fehler = bauen(vec![("oeffentlich".into(), text(OEFFENTLICH)), ("rp_id".into(), text("andere.example"))]).err().expect("fremde ID");
                assert!(fehler.contains("Passkeys nicht möglich"), "{fehler}");
                assert!(bauen(vec![("oeffentlich".into(), text("https://192.168.178.38"))]).is_err(), "eine IP-Adresse ist keine Relying-Party-ID");
            }

            #[test]
            fn sitzungen_laufen_ab_gelten_nur_fuer_ihr_token_und_sind_begrenzt() {
                let sitzungen = Sitzungen::neu();
                let token = sitzungen.ausstellen(100.0).expect("Token");
                assert!(sitzungen.gueltig(Some(&token), 101.0));
                assert!(!sitzungen.gueltig(Some(&token), 100.0 + Sitzungen::DAUER), "abgelaufen");
                for falsch in [None, Some(""), Some("erfunden"), Some(&token[1..])] {
                    assert!(!sitzungen.gueltig(falsch, 101.0), "{falsch:?}");
                }
                let erste = sitzungen.ausstellen(200.0).expect("Token");
                for _ in 0..70 {
                    sitzungen.ausstellen(201.0).expect("Token");
                }
                assert!(!sitzungen.gueltig(Some(&erste), 202.0), "die älteste Sitzung wurde verdrängt");
                assert!(sitzungen.broken().is_empty());
            }

            #[test]
            fn die_regeln_der_registrierung_und_der_seite_melden_einen_kaputten_passkey_speicher() {
                let gut = standard("passkey-regeln");
                assert!(Registrierung::mit(Geraet::webauthn(OEFFENTLICH), Passkeys::an(&gut.passkeys.datei), Arc::clone(&gut.sitzungen), fest).broken().is_empty());
                let kaputt = Registrierung::mit(Geraet::webauthn(OEFFENTLICH), Passkeys::an(&gut.post.wurzel.join("fehlt/passkeys.json")), Arc::clone(&gut.sitzungen), fest);
                assert_eq!(kaputt.broken(), vec!["Der Passkey-Speicher ist gültig"]);
                let (seite, zertifikate) = aufbauen("passkey-regeln-seite");
                let seite = Seite::neu(seite, zertifikate).mit_registrierung(kaputt);
                assert_eq!(seite.broken(), vec!["Die Herkunftsprüfung, die Annahme und die Registrierung sind gültig"]);
            }

            #[test]
            fn der_befehl_passkey_code_gibt_den_code_aus_und_haelt_die_regeln() {
                assert!(Werft::suchen("passkey-code").is_some() && Werft::suchen("passkeycode").is_some());
                assert!(Werft.broken().is_empty());
                assert_eq!(PasskeyBefehl::run(&["x".into()], &mut Vec::new()), Err("Aufruf: werft passkey-code".to_owned()));
                let ordner = crate::fundament::tests::ordner("passkey-befehl");
                let passkeys = Passkeys::an(&ordner.join("passkeys.json"));
                let mut aus = Vec::new();
                assert_eq!(PasskeyBefehl::ausstellen(&passkeys, JETZT, &mut aus), Ok(0));
                let text = String::from_utf8(aus).expect("UTF-8");
                assert!(text.contains("10 Minuten") && text.contains("einmal"), "{text}");
                let code = text.split("Passkey: ").nth(1).and_then(|rest| rest.split_whitespace().next()).expect("Code");
                assert!(passkeys.verbrauchen(code, JETZT + 1.0).expect("Prüfung"), "{code}");
                let fremd = Passkeys::an(&ordner.join("fehlt").join("passkeys.json"));
                assert!(PasskeyBefehl::ausstellen(&fremd, JETZT, &mut Vec::new()).expect_err("Ordner fehlt").contains("ungültig"));
            }
        }
    }
}
