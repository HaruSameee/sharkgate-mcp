//! Minimal OAuth 2.1 authorization server for a single owner.
//!
//! * Authorization code + PKCE (S256 only), refresh tokens with rotation and
//!   reuse detection.
//! * The consent step asks for the owner's passphrase (Argon2 hash in the
//!   config). Nobody else can obtain a token even if they know the URL.
//! * Clients: pre-registered (static), Client ID Metadata Documents from
//!   allowlisted hosts (Claude's "published identity"), or optional RFC 7591
//!   dynamic registration. In every case codes only go to `redirect_uris`.
//! * Tokens are opaque random strings; only their SHA-256 is stored.

use std::{
    collections::HashMap,
    net::IpAddr,
    path::PathBuf,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::Result;
use argon2::{Argon2, PasswordHash, PasswordVerifier};
use axum::{
    Form, Json, Router,
    extract::{Query, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{Html, IntoResponse, Redirect, Response},
    routing::{get, post},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::sync::Mutex;

use crate::config::{Config, OauthConfig};

pub const SCOPE: &str = "mcp";
const CODE_TTL: u64 = 300;
const PENDING_TTL: u64 = 600;

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

pub fn random_token(prefix: &str) -> String {
    let mut b = [0u8; 32];
    rand::rng().fill_bytes(&mut b);
    format!("{prefix}{}", URL_SAFE_NO_PAD.encode(b))
}

pub fn sha256_hex(s: &str) -> String {
    let d = Sha256::digest(s.as_bytes());
    d.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn hash_secret(secret: &str) -> Result<String> {
    use argon2::PasswordHasher;
    let mut salt = [0u8; 16];
    rand::rng().fill_bytes(&mut salt);
    let salt =
        argon2::password_hash::SaltString::encode_b64(&salt).map_err(|e| anyhow::anyhow!("{e}"))?;
    Ok(Argon2::default()
        .hash_password(secret.as_bytes(), &salt)
        .map_err(|e| anyhow::anyhow!("{e}"))?
        .to_string())
}

fn verify_secret(secret: &str, phc: &str) -> bool {
    match PasswordHash::new(phc) {
        Ok(h) => Argon2::default()
            .verify_password(secret.as_bytes(), &h)
            .is_ok(),
        Err(_) => false,
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Kind {
    Access,
    Refresh,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredToken {
    kind: Kind,
    client_id: String,
    family: String,
    resource: String,
    scope: String,
    expires_at: u64,
    /// Refresh tokens: set once rotated. Presenting it again revokes the family.
    #[serde(default)]
    rotated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct DynClient {
    client_name: Option<String>,
    redirect_uris: Vec<String>,
    created_at: u64,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct Persisted {
    /// sha256(token) -> token info
    tokens: HashMap<String, StoredToken>,
    /// dynamically registered clients
    clients: HashMap<String, DynClient>,
}

struct Pending {
    client_id: String,
    client_label: String,
    redirect_uri: String,
    state: Option<String>,
    code_challenge: String,
    scope: String,
    created: u64,
}

struct CodeGrant {
    client_id: String,
    redirect_uri: String,
    code_challenge: String,
    scope: String,
    created: u64,
}

struct Inner {
    persisted: Persisted,
    pending: HashMap<String, Pending>,
    codes: HashMap<String, CodeGrant>,
    failures: u32,
    locked_until: u64,
    cimd_cache: HashMap<String, (u64, Vec<String>)>,
}

pub struct OauthServer {
    cfg: OauthConfig,
    issuer: String,
    resource: String,
    state_file: PathBuf,
    inner: Mutex<Inner>,
    http: reqwest::Client,
}

/// Information about a verified access token.
#[derive(Debug, Clone)]
pub struct TokenInfo {
    pub client_id: String,
}

impl OauthServer {
    pub fn new(config: &Config, cfg: OauthConfig) -> Result<Arc<Self>> {
        std::fs::create_dir_all(&config.server.state_dir)?;
        let state_file = config.server.state_dir.join("oauth-state.json");
        let persisted = match std::fs::read_to_string(&state_file) {
            Ok(s) => serde_json::from_str(&s)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Persisted::default(),
            Err(e) => return Err(e.into()),
        };
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        Ok(Arc::new(Self {
            cfg,
            issuer: config.issuer(),
            resource: config.resource_url(),
            state_file,
            inner: Mutex::new(Inner {
                persisted,
                pending: HashMap::new(),
                codes: HashMap::new(),
                failures: 0,
                locked_until: 0,
                cimd_cache: HashMap::new(),
            }),
            http,
        }))
    }

    pub fn resource_metadata_url(&self) -> String {
        format!("{}/.well-known/oauth-protected-resource/mcp", self.issuer)
    }

    pub fn www_authenticate(&self) -> String {
        format!(
            "Bearer error=\"invalid_token\", resource_metadata=\"{}\", scope=\"{SCOPE}\"",
            self.resource_metadata_url()
        )
    }

    fn save(&self, inner: &Inner) {
        let tmp = self.state_file.with_extension("json.tmp");
        let data = match serde_json::to_vec_pretty(&inner.persisted) {
            Ok(d) => d,
            Err(e) => {
                tracing::error!("serialize oauth state: {e}");
                return;
            }
        };
        let res = (|| -> std::io::Result<()> {
            std::fs::write(&tmp, data)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))?;
            }
            std::fs::rename(&tmp, &self.state_file)
        })();
        if let Err(e) = res {
            tracing::error!("saving oauth state: {e}");
        }
    }

    fn gc(inner: &mut Inner) {
        let t = now();
        inner.persisted.tokens.retain(|_, v| v.expires_at > t);
        inner.pending.retain(|_, p| p.created + PENDING_TTL > t);
        inner.codes.retain(|_, c| c.created + CODE_TTL > t);
    }

    /// Verify a bearer token for the MCP endpoint.
    pub async fn verify(&self, token: &str) -> Option<TokenInfo> {
        let h = sha256_hex(token);
        let inner = self.inner.lock().await;
        let t = inner.persisted.tokens.get(&h)?;
        if t.kind != Kind::Access || t.expires_at <= now() || t.resource != self.resource {
            return None;
        }
        Some(TokenInfo {
            client_id: t.client_id.clone(),
        })
    }

    /// Revoke every token (CLI `revoke-all` does the same on the file).
    pub async fn revoke_all(&self) {
        let mut inner = self.inner.lock().await;
        inner.persisted.tokens.clear();
        self.save(&inner);
    }

    fn redirect_allowed(&self, uri: &str) -> bool {
        self.cfg.redirect_uris.iter().any(|r| r == uri)
    }

    /// Resolve a client and check the redirect URI. Returns a label for the
    /// consent page.
    async fn check_client(&self, client_id: &str, redirect_uri: &str) -> Result<String, String> {
        if !self.redirect_allowed(redirect_uri) {
            return Err(format!(
                "redirect_uri `{redirect_uri}` is not in auth.redirect_uris"
            ));
        }
        if let Some(c) = self.cfg.clients.iter().find(|c| c.client_id == client_id) {
            return Ok(c.name.clone().unwrap_or_else(|| c.client_id.clone()));
        }
        {
            let inner = self.inner.lock().await;
            if let Some(c) = inner.persisted.clients.get(client_id) {
                if !c.redirect_uris.iter().any(|r| r == redirect_uri) {
                    return Err("redirect_uri was not registered for this client".into());
                }
                return Ok(format!(
                    "{} (registered client)",
                    c.client_name.clone().unwrap_or_else(|| "unnamed".into())
                ));
            }
        }
        // Client ID Metadata Document
        if let Ok(u) = url::Url::parse(client_id)
            && u.scheme() == "https"
        {
            let host = u.host_str().unwrap_or("").to_ascii_lowercase();
            if !self
                .cfg
                .cimd_allowed_hosts
                .iter()
                .any(|h| h.eq_ignore_ascii_case(&host))
            {
                return Err(format!(
                    "client metadata host `{host}` is not in auth.cimd_allowed_hosts"
                ));
            }
            let uris = self.fetch_cimd(client_id).await?;
            if !uris.iter().any(|r| r == redirect_uri) {
                return Err("redirect_uri is not listed in the client's metadata".into());
            }
            return Ok(host);
        }
        Err(format!("unknown client_id `{client_id}`"))
    }

    async fn fetch_cimd(&self, client_id: &str) -> Result<Vec<String>, String> {
        {
            let inner = self.inner.lock().await;
            if let Some((at, uris)) = inner.cimd_cache.get(client_id)
                && at + 600 > now()
            {
                return Ok(uris.clone());
            }
        }
        let resp = self
            .http
            .get(client_id)
            .header(header::ACCEPT, "application/json")
            .send()
            .await
            .map_err(|e| format!("fetching client metadata: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!("client metadata returned {}", resp.status()));
        }
        let bytes = resp.bytes().await.map_err(|e| e.to_string())?;
        if bytes.len() > 64 * 1024 {
            return Err("client metadata too large".into());
        }
        #[derive(Deserialize)]
        struct Doc {
            client_id: String,
            #[serde(default)]
            redirect_uris: Vec<String>,
        }
        let doc: Doc =
            serde_json::from_slice(&bytes).map_err(|e| format!("client metadata: {e}"))?;
        if doc.client_id != client_id {
            return Err("client metadata client_id does not match its URL".into());
        }
        let mut inner = self.inner.lock().await;
        inner
            .cimd_cache
            .insert(client_id.to_string(), (now(), doc.redirect_uris.clone()));
        Ok(doc.redirect_uris)
    }

    fn issue_pair(
        &self,
        inner: &mut Inner,
        client_id: &str,
        scope: &str,
        family: Option<String>,
    ) -> serde_json::Value {
        let family = family.unwrap_or_else(|| random_token(""));
        let at = random_token("sg_at_");
        let rt = random_token("sg_rt_");
        let t = now();
        inner.persisted.tokens.insert(
            sha256_hex(&at),
            StoredToken {
                kind: Kind::Access,
                client_id: client_id.into(),
                family: family.clone(),
                resource: self.resource.clone(),
                scope: scope.into(),
                expires_at: t + self.cfg.access_token_ttl_secs,
                rotated: false,
            },
        );
        inner.persisted.tokens.insert(
            sha256_hex(&rt),
            StoredToken {
                kind: Kind::Refresh,
                client_id: client_id.into(),
                family,
                resource: self.resource.clone(),
                scope: scope.into(),
                expires_at: t + self.cfg.refresh_token_ttl_secs,
                rotated: false,
            },
        );
        json!({
            "access_token": at,
            "token_type": "Bearer",
            "expires_in": self.cfg.access_token_ttl_secs,
            "refresh_token": rt,
            "scope": scope,
        })
    }

    /// Returns Err(error_code) if the client fails authentication.
    fn authenticate_client(
        &self,
        headers: &HeaderMap,
        form_client_id: Option<&str>,
        form_secret: Option<&str>,
    ) -> Result<String, &'static str> {
        let mut client_id = form_client_id.map(str::to_string);
        let mut secret = form_secret.map(str::to_string);
        if let Some(v) = headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            && let Some(b) = v.strip_prefix("Basic ")
        {
            let dec = base64::engine::general_purpose::STANDARD
                .decode(b.trim())
                .map_err(|_| "invalid_client")?;
            let s = String::from_utf8(dec).map_err(|_| "invalid_client")?;
            let (id, sec) = s.split_once(':').ok_or("invalid_client")?;
            client_id = Some(pct_decode(id));
            secret = Some(pct_decode(sec));
        }
        let client_id = client_id.ok_or("invalid_client")?;
        if let Some(c) = self.cfg.clients.iter().find(|c| c.client_id == client_id)
            && let Some(h) = &c.client_secret_hash
        {
            let ok = secret
                .as_deref()
                .map(|s| verify_secret(s, h))
                .unwrap_or(false);
            if !ok {
                return Err("invalid_client");
            }
        }
        Ok(client_id)
    }
}

fn pct_decode(s: &str) -> String {
    url::form_urlencoded::parse(format!("x={s}").as_bytes())
        .next()
        .map(|(_, v)| v.into_owned())
        .unwrap_or_default()
}

fn s256(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

// ---------------------------------------------------------------- HTTP ----

pub fn router(srv: Arc<OauthServer>) -> Router {
    Router::new()
        .route("/.well-known/oauth-protected-resource", get(prm))
        .route("/.well-known/oauth-protected-resource/mcp", get(prm))
        .route("/.well-known/oauth-authorization-server", get(asm))
        .route("/authorize", get(authorize_get).post(authorize_post))
        .route("/token", post(token))
        .route("/register", post(register))
        .with_state(srv)
}

async fn prm(State(s): State<Arc<OauthServer>>) -> Json<serde_json::Value> {
    Json(json!({
        "resource": s.resource,
        "authorization_servers": [s.issuer],
        "bearer_methods_supported": ["header"],
        "scopes_supported": [SCOPE],
        "resource_name": "sharkgate",
    }))
}

async fn asm(State(s): State<Arc<OauthServer>>) -> Json<serde_json::Value> {
    let mut m = json!({
        "issuer": s.issuer,
        "authorization_endpoint": format!("{}/authorize", s.issuer),
        "token_endpoint": format!("{}/token", s.issuer),
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["none", "client_secret_post", "client_secret_basic"],
        "scopes_supported": [SCOPE, "offline_access"],
        "authorization_response_iss_parameter_supported": true,
        "client_id_metadata_document_supported": !s.cfg.cimd_allowed_hosts.is_empty(),
    });
    if s.cfg.allow_dynamic_registration {
        m["registration_endpoint"] = json!(format!("{}/register", s.issuer));
    }
    Json(m)
}

#[derive(Deserialize)]
struct AuthorizeQuery {
    response_type: Option<String>,
    client_id: Option<String>,
    redirect_uri: Option<String>,
    state: Option<String>,
    code_challenge: Option<String>,
    code_challenge_method: Option<String>,
    /// Ignored: the only scope is `mcp`.
    #[serde(rename = "scope")]
    _scope: Option<String>,
    resource: Option<String>,
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

fn page(s: &OauthServer, status: StatusCode, body: String) -> Response {
    let form_targets: Vec<String> = s
        .cfg
        .redirect_uris
        .iter()
        .filter_map(|u| url::Url::parse(u).ok())
        .map(|u| u.origin().ascii_serialization())
        .collect();
    let csp = format!(
        "default-src 'none'; style-src 'unsafe-inline'; form-action 'self' {}; frame-ancestors 'none'",
        form_targets.join(" ")
    );
    let html = format!(
        "<!doctype html><html lang=\"ja\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>sharkgate</title>\
<style>body{{font-family:system-ui,sans-serif;max-width:32rem;margin:3rem auto;padding:0 1rem;line-height:1.6}}input{{font-size:1rem;padding:.5rem;width:100%;box-sizing:border-box}}button{{font-size:1rem;padding:.5rem 1rem;margin:.5rem .5rem 0 0}}.err{{color:#b00}}code{{word-break:break-all}}</style></head><body>{body}</body></html>"
    );
    let mut r = (status, Html(html)).into_response();
    let h = r.headers_mut();
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_str(&csp).unwrap(),
    );
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    r
}

fn error_page(s: &OauthServer, msg: &str) -> Response {
    page(
        s,
        StatusCode::BAD_REQUEST,
        format!(
            "<h1>接続できません</h1><p class=\"err\">{}</p>",
            html_escape(msg)
        ),
    )
}

fn consent_body(id: &str, p: &Pending, err: Option<&str>) -> String {
    let host = url::Url::parse(&p.redirect_uri)
        .ok()
        .and_then(|u| u.host_str().map(str::to_string))
        .unwrap_or_default();
    format!(
        "<h1>sharkgate への接続</h1>\
<p><b>{client}</b> がこのサーバーの道具を使う許可を求めています。</p>\
<p>許可すると、トークンは <code>{host}</code> に渡されます。心当たりがなければ拒否してください。</p>\
{err}\
<form method=\"post\" action=\"/authorize\">\
<input type=\"hidden\" name=\"request_id\" value=\"{id}\">\
<label>パスフレーズ<input type=\"password\" name=\"passphrase\" autocomplete=\"current-password\" autofocus></label>\
<button name=\"decision\" value=\"allow\" type=\"submit\">許可</button>\
<button name=\"decision\" value=\"deny\" type=\"submit\">拒否</button>\
</form>",
        client = html_escape(&p.client_label),
        host = html_escape(&host),
        err = err
            .map(|e| format!("<p class=\"err\">{}</p>", html_escape(e)))
            .unwrap_or_default(),
        id = html_escape(id),
    )
}

async fn authorize_get(
    State(s): State<Arc<OauthServer>>,
    Query(q): Query<AuthorizeQuery>,
) -> Response {
    let (Some(client_id), Some(redirect_uri)) = (q.client_id.clone(), q.redirect_uri.clone())
    else {
        return error_page(&s, "client_id と redirect_uri が必要です");
    };
    // Validate client + redirect before ever redirecting anywhere.
    let label = match s.check_client(&client_id, &redirect_uri).await {
        Ok(l) => l,
        Err(e) => {
            tracing::warn!(client_id, redirect_uri, "authorize rejected: {e}");
            return error_page(&s, &e);
        }
    };
    let fail = |err: &str, desc: &str| -> Response {
        let mut u = url::Url::parse(&redirect_uri).unwrap();
        {
            let mut qp = u.query_pairs_mut();
            qp.append_pair("error", err)
                .append_pair("error_description", desc);
            if let Some(st) = &q.state {
                qp.append_pair("state", st);
            }
            qp.append_pair("iss", &s.issuer);
        }
        Redirect::to(u.as_str()).into_response()
    };
    if q.response_type.as_deref() != Some("code") {
        return fail("unsupported_response_type", "only code is supported");
    }
    let Some(challenge) = q
        .code_challenge
        .clone()
        .filter(|c| (43..=128).contains(&c.len()))
    else {
        return fail("invalid_request", "PKCE code_challenge is required");
    };
    if q.code_challenge_method.as_deref() != Some("S256") {
        return fail("invalid_request", "code_challenge_method must be S256");
    }
    if let Some(r) = &q.resource
        && r.trim_end_matches('/') != s.resource
    {
        return fail("invalid_target", "unknown resource");
    }
    let scope = SCOPE.to_string();
    let id = random_token("");
    let p = Pending {
        client_id,
        client_label: label,
        redirect_uri,
        state: q.state,
        code_challenge: challenge,
        scope,
        created: now(),
    };
    let body = consent_body(&id, &p, None);
    {
        let mut inner = s.inner.lock().await;
        OauthServer::gc(&mut inner);
        if inner.pending.len() > 100 {
            return error_page(&s, "保留中のリクエストが多すぎます。少し待ってください");
        }
        inner.pending.insert(id, p);
    }
    page(&s, StatusCode::OK, body)
}

#[derive(Deserialize)]
struct AuthorizeForm {
    request_id: String,
    passphrase: Option<String>,
    decision: String,
}

async fn authorize_post(
    State(s): State<Arc<OauthServer>>,
    Form(f): Form<AuthorizeForm>,
) -> Response {
    let mut inner = s.inner.lock().await;
    OauthServer::gc(&mut inner);
    let Some(p) = inner.pending.remove(&f.request_id) else {
        return error_page(
            &s,
            "リクエストの期限が切れました。Claude からやり直してください",
        );
    };
    let redirect_with = |params: &[(&str, &str)]| -> Response {
        let mut u = url::Url::parse(&p.redirect_uri).unwrap();
        {
            let mut qp = u.query_pairs_mut();
            for (k, v) in params {
                qp.append_pair(k, v);
            }
            if let Some(st) = &p.state {
                qp.append_pair("state", st);
            }
            qp.append_pair("iss", &s.issuer);
        }
        Redirect::to(u.as_str()).into_response()
    };
    if f.decision != "allow" {
        return redirect_with(&[("error", "access_denied")]);
    }
    let t = now();
    if inner.locked_until > t {
        let body = consent_body(
            &f.request_id,
            &p,
            Some("失敗が続いたのでロック中です。時間をおいてください"),
        );
        inner.pending.insert(f.request_id.clone(), p);
        return page(&s, StatusCode::TOO_MANY_REQUESTS, body);
    }
    let pass = f.passphrase.unwrap_or_default();
    let hash = s.cfg.passphrase_hash.clone();
    // Argon2 is deliberately slow; don't block the runtime.
    drop(inner);
    let ok = tokio::task::spawn_blocking(move || verify_secret(&pass, &hash))
        .await
        .unwrap_or(false);
    let mut inner = s.inner.lock().await;
    if !ok {
        inner.failures += 1;
        tracing::warn!(
            failures = inner.failures,
            "wrong passphrase on consent page"
        );
        if inner.failures >= s.cfg.max_failed_attempts {
            inner.locked_until = t + s.cfg.lockout_secs;
            inner.failures = 0;
        }
        let body = consent_body(&f.request_id, &p, Some("パスフレーズが違います"));
        inner.pending.insert(f.request_id.clone(), p);
        return page(&s, StatusCode::UNAUTHORIZED, body);
    }
    inner.failures = 0;
    let code = random_token("sg_code_");
    inner.codes.insert(
        sha256_hex(&code),
        CodeGrant {
            client_id: p.client_id.clone(),
            redirect_uri: p.redirect_uri.clone(),
            code_challenge: p.code_challenge.clone(),
            scope: p.scope.clone(),
            created: t,
        },
    );
    tracing::info!(client_id = p.client_id, "authorization granted");
    redirect_with(&[("code", &code)])
}

#[derive(Deserialize)]
struct TokenForm {
    grant_type: String,
    code: Option<String>,
    redirect_uri: Option<String>,
    code_verifier: Option<String>,
    refresh_token: Option<String>,
    client_id: Option<String>,
    client_secret: Option<String>,
    resource: Option<String>,
}

fn token_error(status: StatusCode, err: &str, desc: &str) -> Response {
    let mut r = (
        status,
        Json(json!({"error": err, "error_description": desc})),
    )
        .into_response();
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

fn token_ok(v: serde_json::Value) -> Response {
    let mut r = Json(v).into_response();
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r.headers_mut()
        .insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    r
}

async fn token(
    State(s): State<Arc<OauthServer>>,
    headers: HeaderMap,
    Form(f): Form<TokenForm>,
) -> Response {
    if let Some(r) = &f.resource
        && r.trim_end_matches('/') != s.resource
    {
        return token_error(
            StatusCode::BAD_REQUEST,
            "invalid_target",
            "unknown resource",
        );
    }
    let client_id =
        match s.authenticate_client(&headers, f.client_id.as_deref(), f.client_secret.as_deref()) {
            Ok(c) => c,
            Err(e) => {
                return token_error(StatusCode::UNAUTHORIZED, e, "client authentication failed");
            }
        };
    let mut inner = s.inner.lock().await;
    OauthServer::gc(&mut inner);
    match f.grant_type.as_str() {
        "authorization_code" => {
            let (Some(code), Some(verifier)) = (f.code.as_deref(), f.code_verifier.as_deref())
            else {
                return token_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "code and code_verifier required",
                );
            };
            // single use: remove regardless of outcome
            let Some(g) = inner.codes.remove(&sha256_hex(code)) else {
                return token_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_grant",
                    "unknown or expired code",
                );
            };
            if g.client_id != client_id {
                return token_error(StatusCode::BAD_REQUEST, "invalid_grant", "client mismatch");
            }
            if f.redirect_uri.as_deref() != Some(g.redirect_uri.as_str()) {
                return token_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_grant",
                    "redirect_uri mismatch",
                );
            }
            if !bool::from(s256(verifier).as_bytes().ct_eq(g.code_challenge.as_bytes())) {
                return token_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_grant",
                    "PKCE verification failed",
                );
            }
            let v = s.issue_pair(&mut inner, &client_id, &g.scope, None);
            s.save(&inner);
            token_ok(v)
        }
        "refresh_token" => {
            let Some(rt) = f.refresh_token.as_deref() else {
                return token_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "refresh_token required",
                );
            };
            let h = sha256_hex(rt);
            let Some(old) = inner.persisted.tokens.get(&h).cloned() else {
                return token_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_grant",
                    "unknown refresh token",
                );
            };
            if old.kind != Kind::Refresh || old.client_id != client_id || old.resource != s.resource
            {
                return token_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_grant",
                    "refresh token mismatch",
                );
            }
            if old.rotated {
                // Replay of a rotated token: assume theft, kill the family.
                let fam = old.family.clone();
                inner.persisted.tokens.retain(|_, t| t.family != fam);
                s.save(&inner);
                tracing::warn!(client_id, "refresh token reuse detected; family revoked");
                return token_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_grant",
                    "refresh token reused",
                );
            }
            if let Some(t) = inner.persisted.tokens.get_mut(&h) {
                t.rotated = true;
            }
            // old access tokens of the family stay valid until expiry
            let v = s.issue_pair(&mut inner, &client_id, &old.scope, Some(old.family));
            s.save(&inner);
            token_ok(v)
        }
        _ => token_error(
            StatusCode::BAD_REQUEST,
            "unsupported_grant_type",
            "unsupported grant_type",
        ),
    }
}

#[derive(Deserialize)]
struct RegisterReq {
    #[serde(default)]
    redirect_uris: Vec<String>,
    client_name: Option<String>,
    token_endpoint_auth_method: Option<String>,
}

async fn register(State(s): State<Arc<OauthServer>>, Json(r): Json<RegisterReq>) -> Response {
    if !s.cfg.allow_dynamic_registration {
        return token_error(
            StatusCode::NOT_FOUND,
            "invalid_request",
            "registration disabled",
        );
    }
    if r.redirect_uris.is_empty() || !r.redirect_uris.iter().all(|u| s.redirect_allowed(u)) {
        return token_error(
            StatusCode::BAD_REQUEST,
            "invalid_redirect_uri",
            "redirect_uris must be within the server's allowlist",
        );
    }
    if let Some(m) = &r.token_endpoint_auth_method
        && m != "none"
    {
        return token_error(
            StatusCode::BAD_REQUEST,
            "invalid_client_metadata",
            "only public clients (none)",
        );
    }
    let mut inner = s.inner.lock().await;
    if inner.persisted.clients.len() >= 50 {
        // keep the newest 49
        let mut v: Vec<_> = inner
            .persisted
            .clients
            .iter()
            .map(|(k, c)| (k.clone(), c.created_at))
            .collect();
        v.sort_by_key(|x| x.1);
        for (k, _) in v.iter().take(v.len() - 49) {
            inner.persisted.clients.remove(k);
        }
    }
    let id = random_token("sg_client_");
    let name = r
        .client_name
        .map(|n| n.chars().take(80).collect::<String>());
    inner.persisted.clients.insert(
        id.clone(),
        DynClient {
            client_name: name.clone(),
            redirect_uris: r.redirect_uris.clone(),
            created_at: now(),
        },
    );
    s.save(&inner);
    (
        StatusCode::CREATED,
        Json(json!({
            "client_id": id,
            "client_name": name,
            "redirect_uris": r.redirect_uris,
            "token_endpoint_auth_method": "none",
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
        })),
    )
        .into_response()
}

/// Parse CIDRs once.
pub fn parse_cidrs(list: &[String]) -> Result<Vec<ipnet::IpNet>> {
    list.iter()
        .map(|c| {
            c.parse::<ipnet::IpNet>()
                .map_err(|e| anyhow::anyhow!("cidr `{c}`: {e}"))
        })
        .collect()
}

pub fn ip_allowed(nets: &[ipnet::IpNet], ip: IpAddr) -> bool {
    let ip = match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    };
    nets.iter().any(|n| n.contains(&ip))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pkce_s256_matches_rfc7636_example() {
        assert_eq!(
            s256("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
    }

    #[test]
    fn secret_hash_roundtrip() {
        let h = hash_secret("correct horse").unwrap();
        assert!(verify_secret("correct horse", &h));
        assert!(!verify_secret("wrong", &h));
    }

    #[test]
    fn cidr_check() {
        let n = parse_cidrs(&["160.79.104.0/21".into()]).unwrap();
        assert!(ip_allowed(&n, "160.79.105.3".parse().unwrap()));
        assert!(ip_allowed(&n, "::ffff:160.79.105.3".parse().unwrap()));
        assert!(!ip_allowed(&n, "1.2.3.4".parse().unwrap()));
    }
}
