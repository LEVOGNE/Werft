#![forbid(unsafe_code)]

#[macro_use]
mod fundament;
mod fach;
mod leser;
mod server;
mod speicher;

use std::{any::Any, env, io, net::SocketAddr, sync::Arc, time::Instant};

use axum::{
    extract::DefaultBodyLimit,
    middleware,
    response::{IntoResponse, Response},
};
use fach::*;
use fundament::*;
#[cfg(test)]
use leser::*;
use server::*;
use speicher::*;
use tower_http::{
    catch_panic::CatchPanicLayer,
    compression::{
        CompressionLayer,
        predicate::{DefaultPredicate, Predicate, SizeAbove},
    },
    services::{ServeDir, ServeFile},
};

struct Server;

impl Server {
    async fn run() -> Result<(), String> {
        let settings = Settings::from_env()?;
        Resources::check()?;
        let database = Database { path: settings.database.clone() };
        database.migrate()?;
        let assets = if settings.production { Some(Arc::new(Assets::load(&settings.static_dir)?)) } else { None };
        let state = AppState { database, auth: Arc::new(Auth::new(&settings)?), files: ServeDir::new(&settings.static_dir), index: ServeFile::new(settings.static_dir.join("index.html")), assets };
        let limit = RateLimit { throttle: Throttle::new(settings.rate, 60), client: Client::mit(settings.proxy) };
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
        ("werft.passkeycode", PasskeyBefehl::run),
    ];
    const SCHREIBWEISEN: &'static [(&'static str, &'static str)] = &[("tresor-bestand", "tresorbestand"), ("passkey-code", "passkeycode")];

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
