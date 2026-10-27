//! arthurp.fr — Hub (réécriture Rust)
//! Serveur HTTP haute performance : Axum + Askama (templates compilés).
//!
//! Sécurité : CSP stricte (aucun JS servi), en-têtes de sécurité complets,
//! rate limiting par IP, aucune entrée utilisateur reflétée dans les
//! réponses, échappement systématique (Askama pour le HTML, manuel pour
//! le JSON-LD et les SVG).

mod data;

use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use askama::Template;
use axum::{
    body::Body,
    extract::{ConnectInfo, Path, Request, State},
    http::{header, HeaderName, HeaderValue, StatusCode},
    middleware::{self, Next},
    response::{Html, IntoResponse, Redirect, Response},
    routing::get,
    Router,
};
use chrono::{Datelike, Utc};
use tower_http::{compression::CompressionLayer, trace::TraceLayer};

use data::{LegalPage, Project};

const SITE_URL: &str = "https://arthurp.fr";
const STYLE_CSS: &str = include_str!("../static/style.css");
// Pas de couleurs hex (#) ici : la chaîne est délimitée par r#"..."#.
const FAVICON_SVG: &str = r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><rect width="64" height="64" rx="14" fill="hsl(38,32%,27%)"/><text x="32" y="45" font-family="Georgia, serif" font-size="38" fill="hsl(38,36%,82%)" text-anchor="middle">A</text></svg>"#;

// ---------------------------------------------------------------------------
// Templates (Askama — vérifiés à la compilation, échappement automatique)
// ---------------------------------------------------------------------------

#[derive(Template)]
#[template(path = "index.html")]
struct IndexTpl<'a> {
    projects: &'a [Project],
    count: usize,
    json_ld: String,
    year: i32,
}

#[derive(Template)]
#[template(path = "project.html")]
struct ProjectTpl<'a> {
    p: &'a Project,
    has_github: bool,
    screenshots: Vec<String>,
    json_ld: String,
    year: i32,
}

#[derive(Template)]
#[template(path = "legal.html")]
struct LegalTpl<'a> {
    page: &'a LegalPage,
    year: i32,
}

#[derive(Template)]
#[template(path = "notfound.html")]
struct NotFoundTpl {
    year: i32,
}

/// Wrapper : transforme un template Askama en réponse Axum.
struct View<T>(T);

impl<T: Template> IntoResponse for View<T> {
    fn into_response(self) -> Response {
        match self.0.render() {
            Ok(body) => Html(body).into_response(),
            Err(err) => {
                tracing::error!("échec de rendu de template : {}", err);
                (StatusCode::INTERNAL_SERVER_ERROR, "Erreur interne du serveur").into_response()
            }
        }
    }
}

fn current_year() -> i32 {
    Utc::now().year()
}

// ---------------------------------------------------------------------------
// Rate limiting (fenêtre fixe par IP, en mémoire, nettoyage opportuniste)
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct AppState {
    limiter: Arc<RateLimiter>,
}

struct RateLimiter {
    hits: Mutex<HashMap<IpAddr, (Instant, u32)>>,
    limit: u32,
    window: Duration,
}

impl RateLimiter {
    fn new(limit: u32, window: Duration) -> Self {
        Self { hits: Mutex::new(HashMap::new()), limit, window }
    }

    fn allow(&self, ip: IpAddr) -> bool {
        let mut hits = match self.hits.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        let now = Instant::now();
        if hits.len() > 8192 {
            hits.retain(|_, (start, _)| now.duration_since(*start) < self.window);
        }
        let entry = hits.entry(ip).or_insert((now, 0));
        if now.duration_since(entry.0) >= self.window {
            *entry = (now, 0);
        }
        entry.1 += 1;
        entry.1 <= self.limit
    }
}

async fn rate_limit(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    req: Request,
    next: Next,
) -> Response {
    if !state.limiter.allow(addr.ip()) {
        tracing::warn!("rate limit dépassée pour {}", addr.ip());
        let mut res = (StatusCode::TOO_MANY_REQUESTS, "Trop de requêtes — patientez une minute.").into_response();
        res.headers_mut().insert(header::RETRY_AFTER, HeaderValue::from_static("60"));
        return res;
    }
    next.run(req).await
}

// ---------------------------------------------------------------------------
// En-têtes de sécurité
// ---------------------------------------------------------------------------

const CSP: &str = "default-src 'none'; style-src 'self'; img-src 'self'; script-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'";

async fn security_headers(req: Request, next: Next) -> Response {
    let mut res = next.run(req).await;
    let headers = res.headers_mut();
    const HEADERS: [(&str, &str); 8] = [
        ("content-security-policy", CSP),
        ("x-content-type-options", "nosniff"),
        ("x-frame-options", "DENY"),
        ("referrer-policy", "strict-origin-when-cross-origin"),
        ("permissions-policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=(), interest-cohort=()"),
        ("strict-transport-security", "max-age=63072000; includeSubDomains"),
        ("cross-origin-opener-policy", "same-origin"),
        ("cross-origin-resource-policy", "same-origin"),
    ];
    for (name, value) in HEADERS {
        headers.insert(HeaderName::from_static(name), HeaderValue::from_static(value));
    }
    if !headers.contains_key(header::CACHE_CONTROL) {
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("public, max-age=300"));
    }
    res
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

async fn home() -> Response {
    View(IndexTpl {
        projects: data::PROJECTS,
        count: data::PROJECTS.len(),
        json_ld: website_json_ld(),
        year: current_year(),
    })
    .into_response()
}

async fn project_page(Path(slug): Path<String>) -> Response {
    match data::find_project(&slug) {
        Some(p) => View(ProjectTpl {
            p,
            has_github: !p.github_url.is_empty(),
            screenshots: (1..=3).map(|i| format!("/img/{}/{}", p.slug, i)).collect(),
            json_ld: project_json_ld(p),
            year: current_year(),
        })
        .into_response(),
        None => not_found().await,
    }
}

async fn legal_page(Path(slug): Path<String>) -> Response {
    match data::LEGAL_PAGES.iter().find(|page| page.slug == slug) {
        Some(page) => View(LegalTpl { page, year: current_year() }).into_response(),
        None => not_found().await,
    }
}

async fn not_found() -> Response {
    (StatusCode::NOT_FOUND, View(NotFoundTpl { year: current_year() })).into_response()
}

async fn healthz() -> Response {
    (StatusCode::OK, "ok").into_response()
}

// ---------------------------------------------------------------------------
// Assets statiques / techniques
// ---------------------------------------------------------------------------

fn asset(content_type: &'static str, cache_control: &'static str, body: impl Into<Body>) -> Response {
    let mut res = Response::new(body.into());
    let headers = res.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static(cache_control));
    res
}

async fn style_css() -> Response {
    asset("text/css; charset=utf-8", "public, max-age=3600", STYLE_CSS)
}

async fn favicon() -> Response {
    asset("image/svg+xml", "public, max-age=604800", FAVICON_SVG)
}

async fn favicon_ico() -> Response {
    Redirect::permanent("/favicon.svg").into_response()
}

async fn robots_txt() -> Response {
    asset("text/plain; charset=utf-8", "public, max-age=86400", format!("User-agent: *\nAllow: /\nSitemap: {}/sitemap.xml\n", SITE_URL))
}

async fn sitemap_xml() -> Response {
    let today = Utc::now().format("%Y-%m-%d");
    let mut xml = String::with_capacity(2560);
    xml.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<urlset xmlns=\"http://www.sitemaps.org/schemas/sitemap/0.9\">\n");
    xml.push_str(&format!("<url><loc>{}</loc><lastmod>{}</lastmod><priority>1.0</priority></url>\n", SITE_URL, today));
    for p in data::PROJECTS {
        xml.push_str(&format!("<url><loc>{}/projets/{}</loc><lastmod>{}</lastmod><priority>0.8</priority></url>\n", SITE_URL, p.slug, today));
    }
    for page in data::LEGAL_PAGES {
        xml.push_str(&format!("<url><loc>{}/legal/{}</loc><priority>0.3</priority></url>\n", SITE_URL, page.slug));
    }
    xml.push_str("</urlset>");
    asset("application/xml; charset=utf-8", "public, max-age=3600", xml)
}

/// Placeholder d'aperçu : SVG généré à la volée, uniquement à partir de
/// données statiques (aucune entrée utilisateur n'est reflétée).
async fn screenshot(Path((slug, n)): Path<(String, u32)>) -> Response {
    let Some(p) = data::find_project(&slug) else {
        return not_found().await;
    };
    if !(1..=3).contains(&n) {
        return not_found().await;
    }
    let hue = slug.bytes().fold(0u32, |acc, b| acc.wrapping_mul(31).wrapping_add(u32::from(b))) % 360;
    let title = xml_escape(p.title);
    let domain = xml_escape(p.url.trim_start_matches("https://").trim_end_matches('/'));
    let svg = format!(
        r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 800 500" role="img" aria-label="Aperçu {n} de {title}">
<rect width="800" height="500" fill="hsl({hue}, 18%, 16%)"/>
<rect x="28" y="28" width="744" height="444" rx="18" fill="hsl({hue}, 20%, 22%)" stroke="hsl({hue}, 22%, 34%)" stroke-width="2"/>
<circle cx="76" cy="76" r="20" fill="hsl({hue}, 45%, 45%)"/>
<rect x="112" y="64" width="260" height="12" rx="6" fill="hsl({hue}, 18%, 42%)"/>
<rect x="112" y="88" width="170" height="9" rx="5" fill="hsl({hue}, 15%, 34%)"/>
<rect x="60" y="130" width="680" height="2" fill="hsl({hue}, 15%, 32%)"/>
<text x="400" y="265" text-anchor="middle" font-family="system-ui, sans-serif" font-size="36" font-weight="600" fill="hsl({hue}, 25%, 90%)">{title}</text>
<text x="400" y="305" text-anchor="middle" font-family="system-ui, sans-serif" font-size="19" fill="hsl({hue}, 18%, 68%)">{domain} — capture {n}</text>
<rect x="60" y="370" width="180" height="14" rx="7" fill="hsl({hue}, 15%, 30%)"/>
<rect x="260" y="370" width="120" height="14" rx="7" fill="hsl({hue}, 15%, 26%)"/>
</svg>"#,
        n = n,
        hue = hue,
        title = title,
        domain = domain,
    );
    asset("image/svg+xml", "public, max-age=86400", svg)
}

// ---------------------------------------------------------------------------
// Échappement manuel (JSON-LD / SVG) — le HTML est échappé par Askama
// ---------------------------------------------------------------------------

fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            _ => out.push(c),
        }
    }
    out
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\u0022"),
            '\\' => out.push_str("\\u005c"),
            '<' => out.push_str("\\u003c"),
            '>' => out.push_str("\\u003e"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            _ => {
                if (c as u32) < 0x20 {
                    out.push_str(&format!("\\u{:04x}", c as u32));
                } else {
                    out.push(c);
                }
            }
        }
    }
    out
}

fn project_json_ld(p: &Project) -> String {
    let mut out = String::with_capacity(384);
    out.push_str("{\"@context\":\"https://schema.org\",\"@type\":\"WebApplication\"");
    out.push_str(&format!(",\"name\":\"{}\"", json_escape(p.title)));
    out.push_str(&format!(",\"url\":\"{}\"", json_escape(p.url)));
    out.push_str(&format!(",\"description\":\"{}\"", json_escape(p.tagline)));
    out.push_str(",\"applicationCategory\":\"WebApplication\",\"operatingSystem\":\"Web\",\"inLanguage\":\"fr-FR\",\"isAccessibleForFree\":true");
    if !p.github_url.is_empty() {
        out.push_str(&format!(",\"sameAs\":\"{}\"", json_escape(p.github_url)));
    }
    out.push_str(",\"offers\":{\"@type\":\"Offer\",\"price\":\"0\",\"priceCurrency\":\"EUR\"}}");
    out
}

fn website_json_ld() -> String {
    String::from("{\"@context\":\"https://schema.org\",\"@type\":\"WebSite\",\"name\":\"ArthurP.fr\",\"url\":\"https://arthurp.fr/\",\"inLanguage\":\"fr-FR\",\"publisher\":{\"@type\":\"Person\",\"name\":\"Arthur P\"}}")
}

// ---------------------------------------------------------------------------
// Serveur
// ---------------------------------------------------------------------------

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let state = AppState {
        limiter: Arc::new(RateLimiter::new(240, Duration::from_secs(60))),
    };

    let app: Router = Router::new()
        .route("/", get(home))
        .route("/projets/{slug}", get(project_page))
        .route("/legal/{slug}", get(legal_page))
        .route("/img/{slug}/{n}", get(screenshot))
        .route("/style.css", get(style_css))
        .route("/favicon.svg", get(favicon))
        .route("/favicon.ico", get(favicon_ico))
        .route("/robots.txt", get(robots_txt))
        .route("/sitemap.xml", get(sitemap_xml))
        .route("/healthz", get(healthz))
        .fallback(not_found)
        .layer(middleware::from_fn_with_state(state.clone(), rate_limit))
        .layer(middleware::from_fn(security_headers))
        .layer(CompressionLayer::new())
        .layer(TraceLayer::new_for_http())
        .with_state(state);

    let bind_addr: SocketAddr = std::env::var("BIND_ADDR")
        .unwrap_or_else(|_| String::from("127.0.0.1:3000"))
        .parse()
        .expect("BIND_ADDR doit être une adresse valide, ex : 0.0.0.0:3000");

    let listener = tokio::net::TcpListener::bind(bind_addr)
        .await
        .expect("impossible de lier l'adresse (port déjà pris ?)");

    tracing::info!("arthurp.fr (hub Rust) en écoute sur http://{}", bind_addr);
    tracing::info!("{} projets chargés · 0 dépendance runtime · 0 JavaScript envoyé au client", data::PROJECTS.len());

    axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>())
        .with_graceful_shutdown(shutdown_signal())
        .await
        .expect("erreur du serveur HTTP");
}

async fn shutdown_signal() {
    let ctrl_c = async {
        tokio::signal::ctrl_c()
            .await
            .expect("impossible d'installer le gestionnaire Ctrl+C");
    };

    #[cfg(unix)]
    let terminate = async {
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("impossible d'installer le gestionnaire SIGTERM")
            .recv()
            .await;
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }

    tracing::info!("signal d'arrêt reçu, fermeture propre des connexions…");
}
