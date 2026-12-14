//! Configuration file (TOML). Secrets are never stored here in plain text:
//! the passphrase is an Argon2 hash, and bearer tokens are read from env vars.

use std::{collections::BTreeMap, net::SocketAddr, path::PathBuf};

use anyhow::{Context, Result, bail};
use serde::Deserialize;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub server: ServerConfig,
    pub auth: AuthConfig,
    #[serde(default)]
    pub actions: BTreeMap<String, ActionConfig>,
    #[serde(default)]
    pub logs: BTreeMap<String, LogSource>,
    #[serde(default)]
    pub upstreams: BTreeMap<String, UpstreamConfig>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    /// Local listen address. Keep it on 127.0.0.1 (behind cloudflared) or a
    /// Tailscale address; never 0.0.0.0 on a machine with a public IP.
    pub listen: SocketAddr,
    /// Public base URL, e.g. `https://mcp.example.com`. The MCP endpoint is
    /// `{public_url}/mcp`, and that exact URL is what you register in Claude.
    pub public_url: String,
    /// Directory for persistent state (issued token hashes).
    pub state_dir: PathBuf,
    /// JSON Lines audit log of every tool call.
    pub audit_log: Option<PathBuf>,
    /// If this file exists, every tool call is refused (emergency stop).
    pub kill_switch_file: Option<PathBuf>,
    /// Extra Host header values to accept (the public host and the listen
    /// address are always accepted).
    #[serde(default)]
    pub extra_allowed_hosts: Vec<String>,
    /// Name shown to the client in `initialize`.
    #[serde(default = "default_name")]
    pub name: String,
    /// Optional instructions sent to the model at `initialize`.
    pub instructions: Option<String>,
}

fn default_name() -> String {
    "sharkgate".into()
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub enum AuthConfig {
    /// Public entry point: built-in OAuth 2.1 authorization server
    /// (PKCE S256, passphrase consent). Use this for the Claude connector.
    Oauth(OauthConfig),
    /// Internal hop (gateway -> PC agent over Tailscale): a static bearer
    /// token read from an environment variable.
    Bearer {
        token_env: String,
        #[serde(default)]
        ip_allowlist: Option<IpAllowlist>,
    },
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OauthConfig {
    /// Argon2 PHC string produced by `sharkgate hash-passphrase`.
    pub passphrase_hash: String,
    /// Exact redirect URIs that may receive authorization codes.
    #[serde(default = "default_redirects")]
    pub redirect_uris: Vec<String>,
    #[serde(default = "default_access_ttl")]
    pub access_token_ttl_secs: u64,
    #[serde(default = "default_refresh_ttl")]
    pub refresh_token_ttl_secs: u64,
    /// Accept RFC 7591 dynamic client registration ("Register automatically").
    #[serde(default)]
    pub allow_dynamic_registration: bool,
    /// Hosts whose HTTPS Client ID Metadata Documents are accepted
    /// ("Use Claude's published identity"). Empty disables CIMD.
    #[serde(default = "default_cimd_hosts")]
    pub cimd_allowed_hosts: Vec<String>,
    /// Pre-registered clients ("Use your own OAuth client").
    #[serde(default)]
    pub clients: Vec<StaticClient>,
    /// Restrict /mcp, /token and /register by client IP.
    #[serde(default)]
    pub ip_allowlist: Option<IpAllowlist>,
    /// Failed passphrase attempts allowed before a lockout.
    #[serde(default = "default_max_failures")]
    pub max_failed_attempts: u32,
    #[serde(default = "default_lockout")]
    pub lockout_secs: u64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StaticClient {
    pub client_id: String,
    /// Argon2 hash of the client secret. Omit for a public client (PKCE only).
    pub client_secret_hash: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IpAllowlist {
    /// Header carrying the real client IP, set by your reverse proxy
    /// (Cloudflare Tunnel: `CF-Connecting-IP`). Only trust it when the
    /// listener is reachable from the proxy alone.
    pub trusted_header: Option<String>,
    pub cidrs: Vec<String>,
}

fn default_redirects() -> Vec<String> {
    vec!["https://claude.ai/api/mcp/auth_callback".into()]
}
fn default_access_ttl() -> u64 {
    3600
}
fn default_refresh_ttl() -> u64 {
    30 * 24 * 3600
}
fn default_cimd_hosts() -> Vec<String> {
    vec!["claude.ai".into()]
}
fn default_max_failures() -> u32 {
    5
}
fn default_lockout() -> u64 {
    900
}

/// A fixed operation. Runs `argv` directly (no shell). `{name}` placeholders
/// in argv are replaced by validated parameters.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionConfig {
    pub description: String,
    pub argv: Vec<String>,
    pub cwd: Option<PathBuf>,
    /// Extra environment variables. The child otherwise gets only PATH,
    /// HOME/USERPROFILE, LANG and SystemRoot (Windows).
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub params: BTreeMap<String, ParamConfig>,
    #[serde(default = "default_timeout")]
    pub timeout_secs: u64,
    #[serde(default = "default_max_output")]
    pub max_output_bytes: usize,
    /// Changes nothing (status, list, diff...).
    #[serde(default)]
    pub read_only: bool,
    /// Can destroy or overwrite things. Shown to Claude as destructive, so
    /// the client asks before calling unless you allowed it.
    #[serde(default)]
    pub destructive: bool,
    /// Run in the background and return a job id (for builds/deploys that
    /// outlast a tool call). Poll with `job_status`.
    #[serde(default)]
    pub background: bool,
}

fn default_timeout() -> u64 {
    120
}
fn default_max_output() -> usize {
    20_000
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ParamConfig {
    pub description: String,
    /// Regex the whole value must match (anchored automatically).
    pub pattern: String,
    #[serde(default)]
    pub required: bool,
    pub default: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum LogSource {
    /// A single file (tail).
    File { path: PathBuf },
    /// `journalctl -u <unit>` (Linux).
    Journal { unit: String },
}

#[derive(Debug, Clone, Deserialize)]
#[serde(try_from = "RawUpstream")]
pub struct UpstreamConfig {
    pub transport: UpstreamTransport,
    /// Glob patterns of upstream tool names to expose. Empty = none.
    pub allow: Vec<String>,
    /// Glob patterns that are never exposed, even if allowed.
    pub deny: Vec<String>,
    /// Glob patterns marked destructive towards Claude.
    pub destructive: Vec<String>,
    /// Glob patterns we vouch for as read-only. The upstream's own
    /// readOnlyHint is never trusted.
    pub read_only: Vec<String>,
    /// Keep the upstream's own readOnly/destructive hints (our globs still
    /// win). Only for upstreams you control, i.e. another sharkgate agent.
    pub trust_annotations: bool,
    /// Glob patterns of tools that run arbitrary code on the machine
    /// (Blender Python, Unity C# scripts...). They are always marked
    /// destructive, and every call is logged in full (code and result).
    /// They are exposed only while `code_tools_enabled` is true, whether or
    /// not `allow` matches them. `deny` still wins.
    pub code_tools: Vec<String>,
    pub code_tools_enabled: bool,
    /// Per-call timeout.
    pub timeout_secs: u64,
    pub max_output_bytes: usize,
    /// Prepended to descriptions so Claude knows where the tool runs.
    pub label: Option<String>,
}

/// Flat on-disk form. `#[serde(flatten)]` cannot be combined with
/// `deny_unknown_fields`, and we want typos in policy lists to be errors.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawUpstream {
    transport: String,
    url: Option<String>,
    bearer_token_env: Option<String>,
    argv: Option<Vec<String>>,
    #[serde(default)]
    env: BTreeMap<String, String>,
    cwd: Option<PathBuf>,
    allow: Vec<String>,
    #[serde(default)]
    deny: Vec<String>,
    #[serde(default)]
    destructive: Vec<String>,
    #[serde(default)]
    read_only: Vec<String>,
    #[serde(default)]
    trust_annotations: bool,
    #[serde(default)]
    code_tools: Vec<String>,
    #[serde(default = "default_true")]
    code_tools_enabled: bool,
    #[serde(default = "default_upstream_timeout")]
    timeout_secs: u64,
    #[serde(default = "default_max_output")]
    max_output_bytes: usize,
    label: Option<String>,
}

impl TryFrom<RawUpstream> for UpstreamConfig {
    type Error = String;
    fn try_from(r: RawUpstream) -> Result<Self, String> {
        let transport = match r.transport.as_str() {
            "http" => {
                if r.argv.is_some() || !r.env.is_empty() || r.cwd.is_some() {
                    return Err("argv/env/cwd are only for transport = \"stdio\"".into());
                }
                UpstreamTransport::Http {
                    url: r.url.ok_or("transport = \"http\" needs url")?,
                    bearer_token_env: r.bearer_token_env,
                }
            }
            "stdio" => {
                if r.url.is_some() || r.bearer_token_env.is_some() {
                    return Err("url/bearer_token_env are only for transport = \"http\"".into());
                }
                UpstreamTransport::Stdio {
                    argv: r.argv.ok_or("transport = \"stdio\" needs argv")?,
                    env: r.env,
                    cwd: r.cwd,
                }
            }
            other => return Err(format!("unknown transport {other:?} (http or stdio)")),
        };
        Ok(UpstreamConfig {
            transport,
            allow: r.allow,
            deny: r.deny,
            destructive: r.destructive,
            read_only: r.read_only,
            trust_annotations: r.trust_annotations,
            code_tools: r.code_tools,
            code_tools_enabled: r.code_tools_enabled,
            timeout_secs: r.timeout_secs,
            max_output_bytes: r.max_output_bytes,
            label: r.label,
        })
    }
}

fn default_true() -> bool {
    true
}

fn default_upstream_timeout() -> u64 {
    120
}

#[derive(Debug, Clone)]
pub enum UpstreamTransport {
    /// Streamable HTTP MCP server (e.g. MCP for Unity, or another sharkgate).
    Http {
        url: String,
        /// Env var holding a bearer token for the upstream.
        bearer_token_env: Option<String>,
    },
    /// stdio MCP server started as a child process (e.g. blender-mcp).
    Stdio {
        argv: Vec<String>,
        env: BTreeMap<String, String>,
        cwd: Option<PathBuf>,
    },
}

impl Config {
    pub fn load(path: &std::path::Path) -> Result<Self> {
        let text =
            std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        let cfg: Config = toml::from_str(&text).context("parsing config")?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<()> {
        let base = self.public_base()?;
        let host = base.host_str().unwrap_or("");
        let plain_ok = is_loopback_host(host)
            || (matches!(self.auth, AuthConfig::Bearer { .. }) && is_tailnet_host(host));
        if base.scheme() != "https" && !plain_ok {
            bail!(
                "server.public_url must be https (http is accepted only for localhost, \
                 or for a bearer-mode agent on a Tailscale address, whose traffic WireGuard encrypts)"
            );
        }
        let name_re = regex::Regex::new(r"^[a-z0-9_]{1,40}$").unwrap();
        for (name, a) in &self.actions {
            if !name_re.is_match(name) {
                bail!("action name `{name}` must match [a-z0-9_]{{1,40}}");
            }
            if a.argv.is_empty() {
                bail!("action `{name}`: argv is empty");
            }
            if a.read_only && a.destructive {
                bail!("action `{name}`: read_only and destructive are exclusive");
            }
            for (p, pc) in &a.params {
                if !name_re.is_match(p) {
                    bail!("action `{name}`: param name `{p}` must match [a-z0-9_]");
                }
                regex::Regex::new(&format!("^(?:{})$", pc.pattern))
                    .with_context(|| format!("action `{name}` param `{p}`: bad pattern"))?;
            }
            // every placeholder must be a declared param
            let ph = regex::Regex::new(r"\{([a-z0-9_]+)\}").unwrap();
            for arg in &a.argv {
                for c in ph.captures_iter(arg) {
                    if !a.params.contains_key(&c[1]) {
                        bail!("action `{name}`: argv uses undeclared param `{}`", &c[1]);
                    }
                }
            }
            // the program itself must not be parameterised
            if ph.is_match(&a.argv[0]) {
                bail!("action `{name}`: argv[0] must be a fixed program");
            }
        }
        for name in self.logs.keys() {
            if !name_re.is_match(name) {
                bail!("log name `{name}` must match [a-z0-9_]");
            }
        }
        for (name, u) in &self.upstreams {
            if !name_re.is_match(name) {
                bail!("upstream name `{name}` must match [a-z0-9_]");
            }
            for g in u
                .allow
                .iter()
                .chain(&u.deny)
                .chain(&u.destructive)
                .chain(&u.read_only)
                .chain(&u.code_tools)
            {
                globset::Glob::new(g).with_context(|| format!("upstream `{name}`: glob `{g}`"))?;
            }
        }
        if self.server.audit_log.is_none()
            && let Some((name, _)) = self
                .upstreams
                .iter()
                .find(|(_, u)| u.code_tools_enabled && !u.code_tools.is_empty())
        {
            bail!(
                "upstream `{name}` enables code tools, which must be logged: set server.audit_log \
                 (or set code_tools_enabled = false)"
            );
        }
        if let AuthConfig::Oauth(o) = &self.auth {
            argon2::PasswordHash::new(&o.passphrase_hash)
                .map_err(|e| anyhow::anyhow!("auth.passphrase_hash is not a PHC string: {e}"))?;
            if o.redirect_uris.is_empty() {
                bail!("auth.redirect_uris is empty");
            }
        }
        Ok(())
    }

    pub fn public_base(&self) -> Result<url::Url> {
        let u = url::Url::parse(self.server.public_url.trim_end_matches('/'))
            .context("server.public_url")?;
        if u.path() != "/" && !u.path().is_empty() {
            bail!("server.public_url must not have a path (got {})", u.path());
        }
        Ok(u)
    }

    /// Canonical MCP endpoint URL (the OAuth "resource").
    pub fn resource_url(&self) -> String {
        format!("{}/mcp", self.server.public_url.trim_end_matches('/'))
    }

    pub fn issuer(&self) -> String {
        self.server.public_url.trim_end_matches('/').to_string()
    }
}

/// Tailscale addresses: 100.64.0.0/10, fd7a:115c:a1e0::/48, or MagicDNS names.
pub fn is_tailnet_host(h: &str) -> bool {
    if h.ends_with(".ts.net") {
        return true;
    }
    let h = h.trim_start_matches('[').trim_end_matches(']');
    match h.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(v4)) => {
            let o = v4.octets();
            o[0] == 100 && (64..128).contains(&o[1])
        }
        Ok(std::net::IpAddr::V6(v6)) => v6.segments()[..3] == [0xfd7a, 0x115c, 0xa1e0],
        Err(_) => false,
    }
}

pub fn is_loopback_host(h: &str) -> bool {
    h == "localhost" || h == "127.0.0.1" || h == "[::1]" || h == "::1"
}
