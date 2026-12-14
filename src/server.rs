//! HTTP assembly: OAuth endpoints, the authenticated `/mcp` endpoint, and
//! the IP allowlist.

use std::{net::SocketAddr, sync::Arc};

use anyhow::Result;
use axum::{
    Router,
    extract::{ConnectInfo, Request, State},
    http::{HeaderValue, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::get,
};
use rmcp::transport::streamable_http_server::{
    StreamableHttpServerConfig, StreamableHttpService, session::local::LocalSessionManager,
};
use subtle::ConstantTimeEq;

use crate::{
    config::{AuthConfig, Config, IpAllowlist},
    oauth::{self, OauthServer},
    tools::Gateway,
};

/// Who made the request (OAuth client id, or "bearer"); put into request
/// extensions for the audit log.
#[derive(Clone, Debug)]
pub struct Caller(pub String);

enum Verifier {
    Oauth(Arc<OauthServer>),
    Bearer(String),
}

struct AuthState {
    verifier: Verifier,
    allowlist: Option<(Option<String>, Vec<ipnet::IpNet>)>,
}

pub struct App {
    pub router: Router,
    pub oauth: Option<Arc<OauthServer>>,
}

pub fn build(config: Config) -> Result<App> {
    let base = config.public_base()?;
    let mut hosts = vec![
        "localhost".to_string(),
        "127.0.0.1".into(),
        "::1".into(),
        config.server.listen.ip().to_string(),
    ];
    if let Some(h) = base.host_str() {
        hosts.push(h.to_string());
        if let Some(p) = base.port() {
            hosts.push(format!("{h}:{p}"));
        }
    }
    hosts.push(config.server.listen.to_string());
    hosts.extend(config.server.extra_allowed_hosts.iter().cloned());

    let (verifier, allow_cfg, oauth_srv): (
        Verifier,
        Option<IpAllowlist>,
        Option<Arc<OauthServer>>,
    ) = match &config.auth {
        AuthConfig::Oauth(o) => {
            let srv = OauthServer::new(&config, o.clone())?;
            (
                Verifier::Oauth(srv.clone()),
                o.ip_allowlist.clone(),
                Some(srv),
            )
        }
        AuthConfig::Bearer {
            token_env,
            ip_allowlist,
        } => {
            let tok = std::env::var(token_env)
                .map_err(|_| anyhow::anyhow!("auth.token_env: env var {token_env} is not set"))?;
            if tok.len() < 32 {
                anyhow::bail!(
                    "bearer token in {token_env} is too short (min 32 chars); use `sharkgate gen-token`"
                );
            }
            (Verifier::Bearer(tok), ip_allowlist.clone(), None)
        }
    };
    let allowlist = match allow_cfg {
        None => None,
        Some(a) => Some((a.trusted_header.clone(), oauth::parse_cidrs(&a.cidrs)?)),
    };
    let auth = Arc::new(AuthState {
        verifier,
        allowlist,
    });

    let gateway = Gateway::new(config.clone())?;
    // Stateless: no Mcp-Session-Id, every POST is answered on its own with
    // plain JSON. Claude's connector can carry a session id between its own
    // sessions; with server-side sessions that id goes stale after rmcp's
    // 5-minute idle timeout and the next tools/list gets 404 even though
    // initialize worked. Nothing in sharkgate is per-session (jobs, upstream
    // caches and the audit log live in the shared Gateway), so drop them.
    let mcp_cfg = StreamableHttpServerConfig::default()
        .with_allowed_hosts(hosts)
        .with_legacy_session_mode(false)
        .with_json_response(true);
    let mcp = StreamableHttpService::new(
        move || Ok(gateway.clone()),
        Arc::new(LocalSessionManager::default()),
        mcp_cfg,
    );

    let protected = Router::new()
        .nest_service("/mcp", mcp)
        .layer(middleware::from_fn_with_state(auth.clone(), require_token));

    let mut router = Router::new()
        .merge(protected)
        .route("/healthz", get(|| async { "ok" }));
    if let Some(srv) = &oauth_srv {
        // Token/registration endpoints are IP-restricted; the browser-facing
        // /authorize and discovery documents are not.
        let restricted = Router::new().merge(
            oauth::router(srv.clone())
                .route_layer(middleware::from_fn_with_state(auth.clone(), ip_gate_paths)),
        );
        router = router.merge(restricted);
    }
    let router = router
        .layer(middleware::from_fn_with_state(auth, ip_gate_mcp))
        .layer(middleware::from_fn(security_headers));
    Ok(App {
        router,
        oauth: oauth_srv,
    })
}

async fn security_headers(req: Request, next: Next) -> Response {
    let mut r = next.run(req).await;
    r.headers_mut().insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    r
}

fn client_ip(state: &AuthState, req: &Request) -> Option<std::net::IpAddr> {
    let (hdr, _) = state.allowlist.as_ref()?;
    if let Some(h) = hdr {
        return req
            .headers()
            .get(h.as_str())
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.split(',').next())
            .and_then(|s| s.trim().parse().ok());
    }
    req.extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0.ip())
}

fn ip_ok(state: &AuthState, req: &Request) -> bool {
    let Some((_, nets)) = &state.allowlist else {
        return true;
    };
    match client_ip(state, req) {
        Some(ip) => oauth::ip_allowed(nets, ip),
        None => false,
    }
}

fn forbidden() -> Response {
    (StatusCode::FORBIDDEN, "forbidden").into_response()
}

/// Applies the allowlist to /mcp.
async fn ip_gate_mcp(State(s): State<Arc<AuthState>>, req: Request, next: Next) -> Response {
    if req.uri().path().starts_with("/mcp") && !ip_ok(&s, &req) {
        tracing::warn!(path = req.uri().path(), "blocked by ip allowlist");
        return forbidden();
    }
    next.run(req).await
}

/// Applies the allowlist to /token and /register.
async fn ip_gate_paths(State(s): State<Arc<AuthState>>, req: Request, next: Next) -> Response {
    let p = req.uri().path();
    if (p == "/token" || p == "/register") && !ip_ok(&s, &req) {
        tracing::warn!(path = p, "blocked by ip allowlist");
        return forbidden();
    }
    next.run(req).await
}

async fn require_token(State(s): State<Arc<AuthState>>, mut req: Request, next: Next) -> Response {
    let token = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| {
            v.strip_prefix("Bearer ")
                .or_else(|| v.strip_prefix("bearer "))
        })
        .map(str::trim)
        .map(str::to_string);
    let caller = match (&s.verifier, token) {
        (Verifier::Oauth(o), Some(t)) => o.verify(&t).await.map(|i| i.client_id),
        (Verifier::Bearer(expected), Some(t)) => {
            bool::from(t.as_bytes().ct_eq(expected.as_bytes())).then(|| "bearer".to_string())
        }
        _ => None,
    };
    match caller {
        Some(c) => {
            req.extensions_mut().insert(Caller(c));
            next.run(req).await
        }
        None => {
            let www = match &s.verifier {
                Verifier::Oauth(o) => o.www_authenticate(),
                Verifier::Bearer(_) => "Bearer".to_string(),
            };
            let mut r = (
                StatusCode::UNAUTHORIZED,
                axum::Json(serde_json::json!({"error": "invalid_token", "error_description": "authentication required"})),
            )
                .into_response();
            r.headers_mut().insert(
                header::WWW_AUTHENTICATE,
                HeaderValue::from_str(&www).unwrap(),
            );
            r
        }
    }
}

pub async fn serve(config: Config) -> Result<()> {
    let listen = config.server.listen;
    let app = build(config)?;
    let listener = tokio::net::TcpListener::bind(listen).await?;
    tracing::info!("listening on {listen}");
    axum::serve(
        listener,
        app.router
            .into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async {
        let _ = tokio::signal::ctrl_c().await;
    })
    .await?;
    Ok(())
}
