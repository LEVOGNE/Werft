#![forbid(unsafe_code)]

#[macro_use]
mod fundament;
mod fach;
mod leser;
mod speicher;

use std::{
    any::Any,
    collections::{BTreeMap, HashMap},
    env,
    fmt::Write as _,
    fs,
    hash::{DefaultHasher, Hash, Hasher},
    io::{self, BufRead, IsTerminal},
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use axum::serve::{Listener, ListenerExt};
use axum::{
    Json, Router,
    body::{Body, Bytes},
    extract::{ConnectInfo, DefaultBodyLimit, FromRequestParts, Path as UrlPath, Query, Request, State, rejection::JsonRejection},
    http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header, request::Parts},
    middleware::{self, Next},
    response::{AppendHeaders, IntoResponse, Redirect, Response},
    routing::{MethodRouter, any, delete, get, patch, post},
};
use fach::*;
use fundament::*;
use http_body_util::BodyExt;
use leser::*;
use rusqlite::{Connection, OptionalExtension, params, types::Value as SqlValue};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use speicher::*;
use tokio::signal::unix::{SignalKind, signal};
use tokio_rustls::TlsAcceptor;
use tower::ServiceExt;
use tower_http::{
    catch_panic::CatchPanicLayer,
    compression::{
        CompressionLayer,
        predicate::{DefaultPredicate, Predicate, SizeAbove},
    },
    services::{ServeDir, ServeFile},
};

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

struct LaufBefehl;

impl LaufBefehl {
    const LAUF: &'static str = "Aufruf: werft lauf";
    const NACHARBEIT: &'static str = "Aufruf: werft nacharbeit";

    fn lauf(args: &[String], _: &mut dyn io::Write) -> Result<i32, String> {
        if !args.is_empty() {
            return Err(Self::LAUF.into());
        }
        Ok(Self::starten("Prüflauf", Lauf::durchlauf))
    }

    fn nacharbeit(args: &[String], _: &mut dyn io::Write) -> Result<i32, String> {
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

parts!(Interface = 5: Admin, Auth, SecurityHeaders, RateLimit, BodyLimit, CsrfGuard, Assets, AppState, AdminCommand, EinstellungenBefehl, BriefeBefehl, StandardBefehl, TresorBefehl, ConsoleBefehl, StartpaketBefehl, VorschauBefehl, FreigabeBefehl, AktualisierungBefehl, LaufBefehl);

struct Lage<P: Prozess = Prozesse, A: Anfrage = Https> {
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

    fn kassenzeit(tage: i64) -> String {
        Uhr::isominute(tage, 0)
    }

    fn kassenlage(&self, kasse: &KiKasse, liste: &Projektliste) -> JsonWert {
        let JsonWert::Tafel(paare) = kasse.lage(liste) else { return JsonWert::Tafel(Vec::new()) };
        let mut aus = Vec::with_capacity(paare.len() + 2);
        for (name, wert) in paare {
            let nach_monatstage = name == "monatstage";
            aus.push((name, wert));
            if nach_monatstage {
                aus.push(("beginn".to_owned(), Self::text(&Self::kassenzeit(Uhr::monatsanfang(kasse.heute())))));
                aus.push(("ende".to_owned(), Self::text(&Self::kassenzeit(kasse.monatsende()))));
            }
        }
        JsonWert::Tafel(aus)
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
        let kasse = KiKasse::oeffnen(&self.kasse, &self.andere, &projekt.kennung, (self.jetzt)() as i64);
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
        let gelesen = ordner.and_then(|ordner| fs::read(ordner.path().join(Self::VERLAUF)).ok().map(|roh| (ordner.file_name().to_string_lossy().into_owned(), roh)));
        let Some((name, roh)) = gelesen else {
            return Kostenbuch::tafel(vec![("name", Self::text("")), ("schritte", JsonWert::Liste(Vec::new()))]);
        };
        let text = String::from_utf8_lossy(&roh);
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
        let kasse = KiKasse::oeffnen(&self.kasse, &self.andere, Projektliste::CHAT, (self.jetzt)() as i64);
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
        let (beginn, ende) = kasse.zeitraum(liste);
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
        let ordner = self.ort(Ort::BERICHTE).join(name);
        if !ordner.is_dir() {
            return Ok(None);
        }
        let mut paare = vec![("name".to_owned(), Self::text(name))];
        for (feld, datei) in Self::BERICHTSDATEIEN {
            let pfad = ordner.join(datei);
            let inhalt = if pfad.is_file() { fs::read(&pfad).map_err(|fehler| format!("{}: {fehler}", pfad.display()))? } else { Vec::new() };
            paare.push(((*feld).to_owned(), Self::text(&String::from_utf8_lossy(&inhalt).replace("\r\n", "\n").replace('\r', "\n"))));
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
        let chat = KiKasse::oeffnen(&self.kasse, &self.andere, Projektliste::CHAT, jetzt as i64);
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

type Messer = Arc<dyn Fn() -> Result<String, String> + Send + Sync>;

struct PulsZustand {
    stand: u64,
    abdruck: Option<String>,
    hoerer: usize,
    schlaegt: bool,
}

struct Puls {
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

struct Hoerer {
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

struct Herkunft {
    tower: Vec<String>,
    herkunft: String,
    einstellungen: Einstellungen,
}

impl Part for Herkunft {
    type Level = Tier<5>;
    const NAME: &'static str = "Herkunft";
    const RULES: &'static [Rule<Self>] = &[
        Rule { text: "Die Herkunft ist eine https-Adresse", holds: |herkunft| herkunft.herkunft.starts_with("https://") && herkunft.herkunft.len() > "https://".len() },
        Rule { text: "Die Tower-Adressen enthalten die eigene Adresse", holds: |herkunft| herkunft.tower.len() == Herkunft::TOWER.len() + 1 },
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
        Self { tower, herkunft: format!("https://{adresse}"), einstellungen }
    }

    fn kopf(kopf: &HeaderMap, name: impl header::AsHeaderName) -> Option<&str> {
        kopf.get(name).and_then(|wert| wert.to_str().ok())
    }

    fn pruefen(&self, adresse: &str, kopf: &HeaderMap) -> Option<Teile> {
        if self.tower.iter().any(|eigene| eigene == adresse) || !self.einstellungen.im_netz(adresse) {
            return Some(Seite::fehlerteile(StatusCode::FORBIDDEN, "forbidden", Self::NUR_EIGENES_NETZ));
        }
        let fremd = Self::kopf(kopf, header::ORIGIN) != Some(self.herkunft.as_str()) || kopf.get("sec-fetch-site").is_some_and(|wert| wert.to_str().ok() != Some(Self::GLEICHE_HERKUNFT));
        if fremd {
            return Some(Seite::fehlerteile(StatusCode::FORBIDDEN, "forbidden", Self::FREMDE_HERKUNFT));
        }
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
        match JsonLeser::lesen(&roh) {
            Ok(daten @ JsonWert::Tafel(_)) => Ok(daten),
            _ => Err(unlesbar()),
        }
    }
}

type Chatweg = Arc<dyn Fn(&Gespraech, &str, &str, &[(String, String)], &mut Kassenlage) -> Result<JsonWert, String> + Send + Sync>;

type Helferweg = Arc<dyn Fn(&Projekt, &str, &str, &mut Kassenlage) -> Result<JsonWert, String> + Send + Sync>;

type Pruefweg = Arc<dyn Fn(&str, &str, &str) -> (Option<bool>, String) + Send + Sync>;

type Paketweg = Arc<dyn Fn(&str, &str) -> Result<Vec<(String, String)>, String> + Send + Sync>;

struct Dienste {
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

struct Annahme {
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

type Ergebnis = Result<Teile, String>;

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

    fn fuer(ort: &Ort) -> Self {
        let wurzel = ort.wurzel().to_path_buf();
        let unter = |datei: &Path| wurzel.join(datei.strip_prefix("/").unwrap_or(datei));
        let tagebuch = Tagebuch { ziel: ort.tagebuch().map(unter), quellen: Ort::TAGEBUECHER.iter().map(|(_, datei)| unter(Path::new(datei))).collect() };
        Self::mit(wurzel.clone(), tagebuch, Uhr::jetzt)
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

    fn paketname(manifest: &JsonWert) -> Option<String> {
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

struct Seite {
    wurzel: PathBuf,
    zertifikate: PathBuf,
    lage: Option<Lieferant>,
    berichte: Option<Berichtquelle>,
    puls: Option<Arc<Puls>>,
    herkunft: Option<Herkunft>,
    annahme: Option<Arc<Annahme>>,
}

type Lieferant = Arc<dyn Fn() -> Result<JsonWert, String> + Send + Sync>;

type Berichtquelle = Arc<dyn Fn(&str) -> Result<Option<JsonWert>, String> + Send + Sync>;

impl Part for Seite {
    type Level = Tier<5>;
    const NAME: &'static str = "Seite";
    const RULES: &'static [Rule<Self>] = &[
        Rule { text: "Der Seitenordner ist ein Ordner", holds: |seite| seite.wurzel.is_dir() },
        Rule { text: "Der Seitenordner enthält index.html", holds: |seite| seite.wurzel.join(Seite::START).is_file() },
        Rule {
            text: "Die Herkunftsprüfung und die Annahme sind gültig",
            holds: |seite| seite.herkunft.as_ref().is_none_or(|herkunft| herkunft.broken().is_empty()) && seite.annahme.as_ref().is_none_or(|annahme| annahme.broken().is_empty()),
        },
    ];
}

impl Interface for Seite {}

type Teile = (StatusCode, &'static str, Vec<u8>, &'static str);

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
    const ZERTIFIKATE: &'static [(&'static str, &'static str, &'static str)] = &[("/tower-ca.crt", "ca.crt", "application/x-x509-ca-cert")];
    const UNBEKANNT: &'static str = "Unbekannte Anfrage.";
    const NICHT_LESBAR: &'static str = "Die Daten konnten nicht gelesen werden. Details im Protokoll.";
    const LIVE: &'static str = "/api/live";
    const STROM: &'static str = "text/event-stream";
    const NICHT_ANGESCHLOSSEN: &'static str = "Diese Anfrage wird von der Rust-Seite noch nicht beantwortet.";

    fn neu(wurzel: PathBuf, zertifikate: PathBuf) -> Self {
        Self { wurzel, zertifikate, lage: None, berichte: None, puls: None, herkunft: None, annahme: None }
    }

    fn mit_annahme(mut self, herkunft: Herkunft, annahme: Annahme) -> Self {
        self.herkunft = Some(herkunft);
        self.annahme = Some(Arc::new(annahme));
        self
    }

    fn angenommen(&self) -> bool {
        self.herkunft.is_some() && self.annahme.is_some()
    }

    async fn annehmen(&self, request: Request, adresse: &str) -> Teile {
        let (Some(herkunft), Some(annahme)) = (&self.herkunft, &self.annahme) else { return Self::fehlerteile(StatusCode::NOT_IMPLEMENTED, "not_implemented", Self::NICHT_ANGESCHLOSSEN) };
        let (kopf, koerper) = request.into_parts();
        if let Some(abgelehnt) = herkunft.pruefen(adresse, &kopf.headers) {
            return abgelehnt;
        }
        let daten = match herkunft.inhalt(&kopf.headers, koerper).await {
            Ok(daten) => daten,
            Err(abgelehnt) => return abgelehnt,
        };
        let pfad = kopf.uri.path();
        let Some(befehl) = Annahme::befehl(pfad) else { return Self::fehlerteile(StatusCode::NOT_FOUND, "not_found", Self::UNBEKANNT) };
        Annahme::log(befehl, &[("adresse", adresse)]);
        let arbeit = Arc::clone(annahme);
        let fehler = match tokio::task::spawn_blocking(move || arbeit.ausfuehren(befehl, &daten)).await {
            Ok(Ok(teile)) => return teile,
            Ok(Err(fehler)) => fehler,
            Err(fehler) => fehler.to_string(),
        };
        Self::log("fehler", &[("wo", pfad), ("ergebnis", &fehler)]);
        Self::fehlerteile(StatusCode::INTERNAL_SERVER_ERROR, "server", Annahme::UNGEKLAPPT)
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
        finden(Self::DATEIEN, &self.wurzel).or_else(|| finden(Self::ZERTIFIKATE, &self.zertifikate))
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

    fn bereinigt(pfad: &str) -> &str {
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

struct Seitenanfrage;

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
        request.extensions().get::<ConnectInfo<SocketAddr>>().map_or_else(|| Log::LEER.to_string(), |verbindung| verbindung.0.ip().to_string())
    }

    async fn anwenden(request: Request, next: Next) -> Response {
        let beginn = Instant::now();
        let adresse = Self::adresse(&request);
        let methode = request.method().clone();
        let pfad = request.uri().path().to_string();
        let mut antwort = next.run(request).await;
        let kopf = antwort.headers_mut();
        for (name, wert) in Self::KOPF {
            kopf.insert(HeaderName::from_static(name), HeaderValue::from_static(wert));
        }
        kopf.insert(header::SERVER, HeaderValue::from_static(Self::SERVER));
        Self::log(methode.as_str(), &[("wo", &pfad), ("dauer", &format!("{:.1} ms", beginn.elapsed().as_secs_f64() * 1000.0)), ("ergebnis", antwort.status().as_str()), ("adresse", &adresse)]);
        antwort
    }
}

struct Bedienung;

impl Bedienung {
    fn router(seite: Seite) -> Router {
        Self::umhuellen(Router::new().fallback(Self::bedienen).with_state(Arc::new(seite)))
    }

    fn umhuellen(router: Router) -> Router {
        router.layer(CatchPanicLayer::custom(Seitenanfrage::abgestuerzt)).layer(middleware::from_fn(Seitenanfrage::anwenden))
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
            return Seitenanfrage::senden(&Method::POST, seite.annehmen(request, &adresse).await);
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

    async fn abschalten() {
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

struct SeiteBefehl;

impl SeiteBefehl {
    const USAGE: &'static str = "Aufruf: werft seite";
    const ADRESSE: &'static str = "0.0.0.0";

    fn run(args: &[String], _: &mut dyn io::Write) -> Result<i32, String> {
        if !args.is_empty() {
            return Err(Self::USAGE.into());
        }
        let ort = Ort::umgebung()?;
        let zertifikat = Zertifikat::fuer(&ort);
        if zertifikat.sicherstellen().map_err(|fehler| format!("Zertifikat konnte nicht erneuert werden: {fehler}"))? {
            Self::log("zertifikat", &[("ergebnis", "Zertifikat der Seite erneuert")]);
        }
        let lage = Arc::new(Lage::fuer(&ort));
        let (ordner, fuer_status, fuer_chat) = (ort.seite(), lage.clone(), lage.clone());
        let seite = Seite::neu(ort.seite(), ort.tls().to_path_buf())
            .mit_lage(Arc::new(move || fuer_status.status(&ordner)))
            .mit_berichten(Arc::new(move |name| lage.bericht(name)))
            .mit_annahme(Herkunft::aus(Einstellungen::laden()), Annahme::fuer(&ort).mit_diensten(Dienste::fuer(&ort, Arc::new(move || fuer_chat.lage()))));
        let adresse = format!("{}:{}", Self::ADRESSE, ort.port());
        let laufzeit = tokio::runtime::Handle::try_current().map_err(|fehler| format!("Keine Laufzeit: {fehler}"))?;
        tokio::task::block_in_place(|| laufzeit.block_on(Bedienung::starten(&adresse, seite, zertifikat)))?;
        Ok(0)
    }
}

struct TlsStand {
    geprueft: Instant,
    stempel: Option<SystemTime>,
    annehmer: Option<TlsAcceptor>,
}

struct TlsKontext<P: Prozess + Send + Sync = Prozesse> {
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

struct TlsListener {
    angenommen: tokio::sync::mpsc::Receiver<(TlsStrom, SocketAddr)>,
    adresse: SocketAddr,
}

type TlsStrom = tokio_rustls::server::TlsStream<tokio::net::TcpStream>;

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

parts!(Interface = 5: PulsZustand, Hoerer, Seitenanfrage, Bedienung, SeiteBefehl, TlsStand, TlsListener);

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
        axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>()).with_graceful_shutdown(Bedienung::abschalten()).await.map_err(|e| format!("Server beendet mit Fehler: {e}"))
    }

    fn crashed(_: Box<dyn Any + Send + 'static>) -> Response {
        Problem::internal().into_response()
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
        ("werft.seite", SeiteBefehl::run),
        ("werft.lauf", LaufBefehl::lauf),
        ("werft.nacharbeit", LaufBefehl::nacharbeit),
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
    use crate::fundament::tests::fundament;
    use crate::fundament::tests::{Kiattrappe, Netzattrappe, Opensslattrappe, ordner};

    pub(crate) const BEISPIELE: [(&str, &[u8]); 5] = [
        ("zustand.json", include_bytes!("../tests/beispiele/zustand.json")),
        ("briefe/20261209-061605-4242-123456.json", include_bytes!("../tests/beispiele/briefe/20261209-061605-4242-123456.json")),
        ("projekte.json", include_bytes!("../tests/beispiele/projekte.json")),
        ("ki-kasse.json", include_bytes!("../tests/beispiele/ki-kasse.json")),
        ("einstellungen.json", include_bytes!("../tests/beispiele/einstellungen.json")),
    ];

    pub(crate) const TAGEBUCH: &[u8] = include_bytes!("../tests/beispiele/tagebuch.jsonl");

    mod server {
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
            http::{HeaderMap, Method, Request, StatusCode},
            routing::get,
        };
        use http_body_util::BodyExt;
        use tower::ServiceExt;

        use std::{sync::Arc, time::Duration};

        use crate::{
            Annahme, Antwort as Netzantwort, Bedienung, Command, Dienste, Einstellungen, Foundation, Herkunft, JsonLeser, JsonWert, Ki, KiAntwort, KiFrage, KiHilfe, Kiorte, Messer, Netzfehler, Ort,
            Part, Prozesse, Puls, Seite, SeiteBefehl, Seitenanfrage, Tagebuch, Tier, TlsKontext, TlsListener, Werft, Zertifikat,
        };

        use super::{Kiattrappe, Netzattrappe, Opensslattrappe, fundament::mitschreiben};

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
            let wurzel = crate::tests::ordner(name);
            let zertifikate = wurzel.join("tls");
            fs::create_dir_all(&zertifikate).expect("TLS");
            let seite = wurzel.join("seite");
            for (url, datei, _) in Seite::DATEIEN {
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
            let tafel = Seite::DATEIEN.iter().chain(Seite::ZERTIFIKATE);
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
            assert_eq!(zahl, 12);
            let (_, _, mit_frage) = holen(&router, Method::GET, "/app.js?v=3").await;
            assert_eq!(mit_frage, inhalt("/app.js"));
        }

        #[tokio::test]
        async fn typen_wie_in_python() {
            let python = fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("strecke/strecke.py")).expect("strecke.py");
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
            let router = Bedienung::umhuellen(Router::new().route("/boese", get(|| async { panic!("Absicht im Test") })).route("/gut", get(|| async { "ok" })));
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
            for methode in [Method::POST, Method::PUT, Method::DELETE, Method::PATCH, Method::OPTIONS] {
                let (status, kopf, koerper) = holen(&router, methode.clone(), "/app.js").await;
                assert_eq!(status, StatusCode::NOT_IMPLEMENTED, "{methode}");
                assert!(String::from_utf8_lossy(&koerper).contains(r#""code": "not_implemented""#), "{methode}");
                assert_eq!(wert(&kopf, "cache-control"), "no-store");
                sicherheitskoepfe(&kopf);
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
            let (seite, zertifikate) = aufbauen(name);
            let wurzel = seite.parent().expect("Wurzel").to_path_buf();
            for ordner in ["srv/auftrag/wunsch", "srv/auftrag/entscheidung", "srv/auftrag/schluessel", "srv/auftrag/vorschau", "srv/seite", "srv/pruef/strecke"] {
                fs::create_dir_all(wurzel.join(ordner)).expect("Ordner");
            }
            fs::write(wurzel.join("srv/seite/projekte.json"), PROJEKTE).expect("Projekte");
            let mut einstellungen = Einstellungen::standard();
            let text = |wert: &str| JsonWert::Text(wert.to_owned());
            einstellungen.mischen(vec![("adresse".into(), text("192.168.178.38")), ("netze".into(), JsonWert::Liste(vec![text("192.168.178.0/24"), text("10.8.0.0/24")]))]);
            let buch = wurzel.join("srv/seite/tagebuch.jsonl");
            let tagebuch = Tagebuch { ziel: Some(buch.clone()), quellen: vec![buch] };
            let mut annahme = Annahme::mit(wurzel.clone(), tagebuch, || 1_000_000.0);
            if let Some(dienste) = dienste(&wurzel) {
                annahme = annahme.mit_diensten(dienste);
            }
            let seite = Seite::neu(seite, zertifikate).mit_annahme(Herkunft::aus(einstellungen), annahme);
            Postfach { router: Bedienung::router(seite), wurzel }
        }

        impl Postfach {
            async fn roh(&self, pfad: &str, adresse: Option<&str>, kopf: &[(&str, &str)], inhalt: &str) -> (StatusCode, HeaderMap, String) {
                let mut anfrage = Request::builder().method(Method::POST).uri(pfad);
                for (name, wert) in kopf {
                    anfrage = anfrage.header(*name, *wert);
                }
                let mut anfrage = anfrage.body(Body::from(inhalt.to_owned())).expect("Anfrage");
                if let Some(adresse) = adresse {
                    anfrage.extensions_mut().insert(ConnectInfo(SocketAddr::new(adresse.parse().expect("Adresse"), 50_000)));
                }
                let antwort = self.router.clone().oneshot(anfrage).await.expect("Antwort");
                let (kopf, koerper) = antwort.into_parts();
                (kopf.status, kopf.headers, String::from_utf8(koerper.collect().await.expect("Körper").to_bytes().to_vec()).expect("UTF-8"))
            }

            async fn von(&self, adresse: &str, pfad: &str, inhalt: &str) -> (StatusCode, String) {
                let laenge = inhalt.len().to_string();
                let kopf = [("origin", HERKUNFT), ("content-type", "application/json"), ("content-length", laenge.as_str())];
                let (status, antwort_kopf, text) = self.roh(pfad, Some(adresse), &kopf, inhalt).await;
                sicherheitskoepfe(&antwort_kopf);
                assert_eq!(wert(&antwort_kopf, "content-type"), "application/json; charset=utf-8");
                assert_eq!(wert(&antwort_kopf, "cache-control"), "no-store");
                (status, text)
            }

            async fn senden(&self, pfad: &str, inhalt: &str) -> (StatusCode, String) {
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
        async fn post_auf_unbekannten_und_noch_nicht_angeschlossenen_pfaden() {
            let post = annahme("post-pfade");
            for pfad in ["/api/gibtsnicht", "/", "/app.js", "/api/auftrag/", "//api/auftrag", "/api/Auftrag", "/api/status", "/api/live"] {
                assert_eq!(post.senden(pfad, "{}").await, (StatusCode::NOT_FOUND, fehler("not_found", "Unbekannte Anfrage.")), "{pfad}");
            }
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
            let wurzel = crate::tests::ordner("protokoll-schluessel");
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
            let python = fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("strecke/strecke.py")).expect("strecke.py");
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
            let kaputt = Herkunft { tower: vec!["127.0.0.1".into()], herkunft: "http://x".into(), einstellungen: Einstellungen::standard() };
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
            assert_eq!(seite_kaputt.broken(), vec!["Die Herkunftsprüfung und die Annahme sind gültig"]);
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
        fn jede_anfrage_wird_mit_adresse_methode_pfad_status_und_dauer_protokolliert() {
            let laufzeit = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("Laufzeit");
            let (router, _, _) = router("server-protokoll");
            let adresse: SocketAddr = "10.1.2.3:5555".parse().expect("Adresse");
            let ((), text) = crate::tests::fundament::mitschreiben(|| {
                laufzeit.block_on(async {
                    let mut mit = Request::builder().method(Method::GET).uri("/app.js?geheim=1").body(Body::empty()).expect("Anfrage");
                    mit.extensions_mut().insert(ConnectInfo(adresse));
                    router.clone().oneshot(mit).await.expect("Antwort");
                    let ohne = Request::builder().method(Method::HEAD).uri("/api/x").body(Body::empty()).expect("Anfrage");
                    router.clone().oneshot(ohne).await.expect("Antwort");
                });
            });
            let zeilen: Vec<&str> = text.lines().collect();
            assert_eq!(zeilen.len(), 2, "{text}");
            for teil in ["quelle=Seitenanfrage", "was=GET", "wo=/app.js", "ergebnis=200", "dauer=", " ms", "mehr=adresse=10.1.2.3"] {
                assert!(zeilen[0].contains(teil), "{teil} fehlt in {}", zeilen[0]);
            }
            for teil in ["was=HEAD", "wo=/api/x", "ergebnis=404", "mehr=adresse=-"] {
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
            let ((), text) = crate::tests::fundament::mitschreiben(|| {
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
            let (angenommen, text) = crate::tests::fundament::mitschreiben(|| kontext.aktuell());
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
            let ((), text) = crate::tests::fundament::mitschreiben(|| {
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
            Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/beispiele/lage")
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
            let wurzel = crate::tests::ordner(name).join("wurzel");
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
            let leer = crate::tests::ordner("status-leer").join("wurzel");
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
                let datei = crate::tests::ordner("abrechnung").join(format!("{}.json", abrechnung.len()));
                fs::create_dir_all(datei.parent().expect("Ordner")).expect("Ordner");
                fs::write(&datei, format!(r#"{{"projekte": {{}}, "abrechnung": {abrechnung}}}"#)).expect("Liste");
                crate::Projektliste::oeffnen(&datei)
            };
            let leer = crate::tests::ordner("abrechnung-kasse").join("fehlt.json");
            let zeitraum = |zeit: i64, abrechnung: &str| crate::KiKasse::oeffnen(&leer, &[], "chat", zeit).zeitraum(&liste(abrechnung));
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
            let seite = crate::tests::ordner("fassung-seite");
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
            assert_eq!(Testlage::kassenzeit(crate::Uhr::monatsanfang(crate::Uhr::tage(2026, 6, 15))), "2026-06-01T00:00+02:00");
            assert_eq!(Testlage::kassenzeit(crate::Uhr::tage(2027, 1, 1)), "2027-01-01T00:00+01:00");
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
            let wurzel = crate::tests::ordner("lage-fuer").join("wurzel");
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
            let ((status, kopf, koerper), protokoll) = crate::tests::fundament::mitschreiben(|| laufzeit.block_on(holen(&router, Method::GET, "/api/status")));
            assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
            assert_eq!(koerper, NICHT_LESBAR.as_bytes());
            assert_eq!(wert(&kopf, "cache-control"), "no-store");
            assert!(protokoll.contains("loadavg"), "{protokoll}");
            let (status, _, _) = laufzeit.block_on(holen(&router, Method::GET, "/app.js"));
            assert_eq!(status, StatusCode::OK, "die Seite lebt nach dem Fehler weiter");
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
                let wurzel = crate::tests::ordner(name);
                fs::create_dir_all(wurzel.join(".config/pruef")).expect("Schlüsselordner");
                fs::write(wurzel.join(".config/pruef/anthropic-key"), format!("{SCHLUESSEL}\n")).expect("Schlüssel");
                fs::create_dir_all(wurzel.join("regeln")).expect("Regeln");
                let liste = crate::Projektliste {
                    datei: PathBuf::new(),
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
            const GOLD_TAGEBUCH: &str = "{\"zeit\": 1796807730.5, \"art\": \"auftrag\", \"projekt\": \"chat\", \"text\": \"wird eingeschätzt: Baue eine Suche für den Chat bitte\"}\n{\"zeit\": 1796807730.5, \"art\": \"auftrag\", \"projekt\": \"chat\", \"text\": \"eingeschätzt: Empfehlung bauen\"}\n{\"zeit\": 1796807730.5, \"art\": \"auftrag\", \"projekt\": \"chat\", \"text\": \"in die Warteschlange gestellt (Platz 1): Zweiter Auftrag für später\"}\n{\"zeit\": 1796807730.5, \"art\": \"auftrag\", \"projekt\": \"chat\", \"text\": \"nach der Einschätzung verworfen\"}\n";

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
            fn auftragsdatei_warteschlange_und_tagebuch_byte_fuer_byte_wie_python() {
                let mut a = aufbau("lauf-gold", &[(EINSCHAETZUNG, 0.1234)], "{}");
                a.lauf.annehmen(&json("{\"art\": \"bauen\", \"projekt\": \"chat\", \"text\": \"  Baue eine Suche für den Chat bitte \", \"ziel\": {\"name\": \"Suche\", \"abschnitt\": 2, \"von\": 5, \"titel\": \"Teil zwei\"}}"));
                assert_eq!(lesen(&a, "srv/pruef/strecke/zustand.json"), GOLD_AUFTRAG);
                a.lauf.annehmen(&json("{\"projekt\": \"chat\", \"text\": \"Zweiter Auftrag für später\", \"sofort\": 1}"));
                assert_eq!(lesen(&a, "srv/pruef/strecke/warteschlange.json"), GOLD_SCHLANGE);
                assert_eq!(a.lauf.ki.ki.fragen().len(), 1, "die Warteschlange fragt die KI nicht");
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
                assert!(feld(&zustand(&a, "rep"), "auftrag").contains("\"status\": \"eingeschätzt\""));
                einwerfen(&a, 2, "{\"art\": \"auftrag-bauen\", \"projekt\": \"rep\"}");
                a.lauf.wuensche(false);
                assert!(feld(&zustand(&a, "rep"), "auftrag").contains("\"status\": \"neu\""));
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
