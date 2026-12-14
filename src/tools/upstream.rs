//! Relaying selected tools of another MCP server (MCP for Unity, blender-mcp,
//! or a sharkgate agent on the PC). Only tools matching `allow` and not
//! matching `deny` are visible or callable.

use std::{
    collections::HashMap,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use globset::{Glob, GlobSet, GlobSetBuilder};
use rmcp::{
    RoleClient, ServiceExt,
    model::{
        CallToolRequestParams, CallToolResult, ContentBlock, JsonObject, Tool, ToolAnnotations,
    },
    service::RunningService,
    transport::{
        StreamableHttpClientTransport, TokioChildProcess,
        streamable_http_client::StreamableHttpClientTransportConfig,
    },
};
use tokio::sync::{Mutex, Notify};

use crate::config::{UpstreamConfig, UpstreamTransport};

type Client = RunningService<RoleClient, ()>;
type ToolMap = HashMap<String, (String, Tool)>;

/// How long a successful listing is reused without asking the upstream.
const FRESH_FOR: Duration = Duration::from_secs(30);
/// After a failure, the upstream is treated as offline for this long:
/// calls fail at once instead of waiting on connect timeouts again.
const OFFLINE_FOR: Duration = Duration::from_secs(30);
/// TCP connect timeout for HTTP upstreams (a PC that is off or asleep
/// otherwise hangs until the OS gives up).
const HTTP_CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
/// Whole MCP handshake with an HTTP upstream.
const HTTP_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(8);
const LIST_TIMEOUT: Duration = Duration::from_secs(10);

pub struct Upstream {
    pub name: String,
    cfg: UpstreamConfig,
    allow: GlobSet,
    deny: GlobSet,
    destructive: GlobSet,
    read_only: GlobSet,
    code: GlobSet,
    client: Mutex<Option<Arc<Client>>>,
    /// exposed name -> (original name, tool as exposed)
    cache: Mutex<Option<(Instant, ToolMap)>>,
    /// Last list that worked, kept across failures so the menu can show it.
    last_good: Mutex<Option<ToolMap>>,
    /// Set after a failure: until then the upstream counts as offline.
    offline_until: Mutex<Option<(Instant, String)>>,
    refreshing: AtomicBool,
    refreshed: Notify,
}

fn set(globs: &[String]) -> GlobSet {
    let mut b = GlobSetBuilder::new();
    for g in globs {
        b.add(Glob::new(g).expect("validated at load"));
    }
    b.build().expect("globset")
}

/// Claude accepts tool names matching ^[a-zA-Z0-9_-]{1,64}$.
pub fn exposed_name(upstream: &str, tool: &str) -> String {
    let clean: String = tool
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let mut n = format!("{upstream}__{clean}");
    n.truncate(64);
    n
}

impl Upstream {
    pub fn new(name: String, cfg: UpstreamConfig) -> Self {
        Self {
            allow: set(&cfg.allow),
            deny: set(&cfg.deny),
            destructive: set(&cfg.destructive),
            read_only: set(&cfg.read_only),
            code: set(&cfg.code_tools),
            name,
            cfg,
            client: Mutex::new(None),
            cache: Mutex::new(None),
            last_good: Mutex::new(None),
            offline_until: Mutex::new(None),
            refreshing: AtomicBool::new(false),
            refreshed: Notify::new(),
        }
    }

    /// Runs arbitrary code on the machine (per our config, not the upstream's).
    pub fn is_code(&self, original: &str) -> bool {
        self.code.is_match(original)
    }

    pub fn permits(&self, original: &str) -> bool {
        if self.deny.is_match(original) {
            return false;
        }
        if self.is_code(original) {
            return self.cfg.code_tools_enabled;
        }
        self.allow.is_match(original)
    }

    async fn connect(&self) -> anyhow::Result<Arc<Client>> {
        let mut guard = self.client.lock().await;
        if let Some(c) = guard.as_ref()
            && !c.is_closed()
        {
            return Ok(c.clone());
        }
        let client = match &self.cfg.transport {
            UpstreamTransport::Http {
                url,
                bearer_token_env,
            } => {
                let mut cfg = StreamableHttpClientTransportConfig::with_uri(url.clone());
                if let Some(env) = bearer_token_env {
                    cfg.auth_header = Some(
                        std::env::var(env)
                            .map_err(|_| anyhow::anyhow!("env var {env} is not set"))?,
                    );
                }
                let http = reqwest::Client::builder()
                    .connect_timeout(HTTP_CONNECT_TIMEOUT)
                    .build()?;
                let transport = StreamableHttpClientTransport::with_client(http, cfg);
                tokio::time::timeout(HTTP_HANDSHAKE_TIMEOUT, ().serve(transport))
                    .await
                    .map_err(|_| anyhow::anyhow!("connect timed out"))??
            }
            UpstreamTransport::Stdio { argv, env, cwd } => {
                let mut cmd = tokio::process::Command::new(&argv[0]);
                // Same hygiene as actions: the child must not inherit our
                // secrets (bearer token env vars etc.).
                cmd.args(&argv[1..])
                    .env_clear()
                    .envs(super::exec::base_env())
                    .envs(env);
                #[cfg(windows)]
                cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
                if let Some(d) = cwd {
                    cmd.current_dir(d);
                }
                let transport = TokioChildProcess::new(cmd)?;
                tokio::time::timeout(Duration::from_secs(60), ().serve(transport))
                    .await
                    .map_err(|_| anyhow::anyhow!("start timed out"))??
            }
        };
        let c = Arc::new(client);
        *guard = Some(c.clone());
        Ok(c)
    }

    async fn reset(&self) {
        *self.client.lock().await = None;
        *self.cache.lock().await = None;
    }

    async fn fresh_cache(&self) -> Option<ToolMap> {
        let c = self.cache.lock().await;
        match c.as_ref() {
            Some((at, m)) if at.elapsed() < FRESH_FOR => Some(m.clone()),
            _ => None,
        }
    }

    async fn mark_offline(&self, why: String) {
        tracing::warn!(upstream = self.name, "offline: {why}");
        *self.offline_until.lock().await = Some((Instant::now() + OFFLINE_FOR, why));
    }

    /// Tools for `tools/list`. Never waits longer than `budget`: if the
    /// upstream doesn't answer in time, the refresh carries on in the
    /// background and the last good list (or nothing) is returned now.
    pub async fn menu_tools(self: &Arc<Self>, budget: Duration) -> Vec<Tool> {
        if let Some(m) = self.fresh_cache().await {
            return sorted(m);
        }
        let notified = self.refreshed.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if !self.refreshing.swap(true, Ordering::SeqCst) {
            let me = self.clone();
            tokio::spawn(async move {
                let _ = me.tools().await;
                me.refreshing.store(false, Ordering::SeqCst);
                me.refreshed.notify_waiters();
            });
        }
        let _ = tokio::time::timeout(budget, notified).await;
        if let Some(m) = self.fresh_cache().await {
            return sorted(m);
        }
        match self.last_good.lock().await.clone() {
            Some(m) => sorted(m),
            None => Vec::new(),
        }
    }

    /// Tools as exposed to Claude. Errors leave the upstream out of the list.
    pub async fn tools(&self) -> anyhow::Result<ToolMap> {
        if let Some(m) = self.fresh_cache().await {
            return Ok(m);
        }
        if let Some((until, why)) = self.offline_until.lock().await.clone()
            && Instant::now() < until
        {
            anyhow::bail!(
                "offline ({why}); retrying in {}s",
                (until - Instant::now()).as_secs() + 1
            );
        }
        let client = match self.connect().await {
            Ok(c) => c,
            Err(e) => {
                self.mark_offline(e.to_string()).await;
                return Err(e);
            }
        };
        let listed = match tokio::time::timeout(LIST_TIMEOUT, client.list_all_tools()).await {
            Ok(Ok(t)) => t,
            Ok(Err(e)) => {
                self.reset().await;
                self.mark_offline(e.to_string()).await;
                return Err(e.into());
            }
            Err(_) => {
                self.reset().await;
                self.mark_offline("listing tools timed out".into()).await;
                anyhow::bail!("listing tools timed out");
            }
        };
        let label = self.cfg.label.clone().unwrap_or_else(|| self.name.clone());
        let mut m = HashMap::new();
        for t in listed {
            let orig = t.name.to_string();
            if !self.permits(&orig) {
                continue;
            }
            let name = exposed_name(&self.name, &orig);
            let mut desc = format!("[{label}] {}", t.description.as_deref().unwrap_or(""));
            if self.is_code(&orig) {
                desc.push_str(" (Runs arbitrary code on this machine. Every call is logged.)");
            }
            // Annotations come from our config only: an upstream (or anything
            // that compromised it) must not be able to label itself harmless.
            let ann = if self.is_code(&orig) || self.destructive.is_match(&orig) {
                ToolAnnotations::new().destructive(true).read_only(false)
            } else if self.read_only.is_match(&orig) {
                ToolAnnotations::new().read_only(true).destructive(false)
            } else if self.cfg.trust_annotations
                && let Some(a) = &t.annotations
            {
                let mut x = ToolAnnotations::new();
                if a.destructive_hint == Some(true) {
                    x = x.destructive(true).read_only(false);
                } else if a.read_only_hint == Some(true) {
                    x = x.read_only(true).destructive(false);
                } else {
                    x = x.read_only(false);
                }
                x
            } else {
                ToolAnnotations::new().read_only(false)
            };
            let exposed =
                Tool::new(name.clone(), desc, t.input_schema.clone()).with_annotations(ann);
            m.insert(name, (orig, exposed));
        }
        *self.cache.lock().await = Some((Instant::now(), m.clone()));
        *self.last_good.lock().await = Some(m.clone());
        *self.offline_until.lock().await = None;
        Ok(m)
    }

    /// Every tool the upstream offers, with whether the policy exposes it.
    /// Used by `sharkgate probe` to help write allowlists.
    pub async fn probe(&self) -> anyhow::Result<Vec<(String, String, String)>> {
        let client = self.connect().await?;
        let listed =
            tokio::time::timeout(Duration::from_secs(20), client.list_all_tools()).await??;
        let mut v: Vec<_> = listed
            .into_iter()
            .map(|t| {
                let n = t.name.to_string();
                let tag = if !self.permits(&n) {
                    "hidden"
                } else if self.is_code(&n) {
                    "CODE"
                } else if self.destructive.is_match(&n) {
                    "DESTRUCTIVE"
                } else if self.read_only.is_match(&n) {
                    "read-only"
                } else {
                    "write"
                };
                let d: String = t
                    .description
                    .as_deref()
                    .unwrap_or("")
                    .split_whitespace()
                    .collect::<Vec<_>>()
                    .join(" ");
                let d: String = d.chars().take(90).collect();
                (n.clone(), tag.to_string(), d)
            })
            .collect();
        v.sort();
        Ok(v)
    }

    pub async fn call(
        &self,
        exposed: &str,
        args: Option<JsonObject>,
    ) -> Result<CallToolResult, String> {
        let map = self
            .tools()
            .await
            .map_err(|e| format!("{} is offline: {e}", self.name))?;
        let Some((orig, _)) = map.get(exposed) else {
            return Err(format!("tool `{exposed}` is not exposed"));
        };
        // re-check against the policy at call time (defence in depth)
        if !self.permits(orig) {
            return Err(format!("tool `{orig}` is not allowed"));
        }
        let client = self.connect().await.map_err(|e| e.to_string())?;
        let mut p = CallToolRequestParams::new(orig.clone());
        if let Some(a) = args {
            p = p.with_arguments(a);
        }
        let res = tokio::time::timeout(
            Duration::from_secs(self.cfg.timeout_secs),
            client.call_tool(p),
        )
        .await;
        match res {
            Ok(Ok(mut r)) => {
                truncate_result(&mut r, self.cfg.max_output_bytes);
                Ok(r)
            }
            Ok(Err(e)) => {
                self.reset().await;
                Err(format!("upstream error: {e}"))
            }
            Err(_) => Err(format!(
                "upstream call timed out after {}s",
                self.cfg.timeout_secs
            )),
        }
    }
}

fn sorted(m: ToolMap) -> Vec<Tool> {
    let mut v: Vec<_> = m.into_values().map(|(_, t)| t).collect();
    v.sort_by(|a, b| a.name.cmp(&b.name));
    v
}

fn truncate_result(r: &mut CallToolResult, max: usize) {
    let mut budget = max;
    for c in r.content.iter_mut() {
        if let ContentBlock::Text(t) = c {
            if t.text.len() > budget {
                let mut idx = budget;
                while !t.text.is_char_boundary(idx) {
                    idx -= 1;
                }
                let dropped = t.text.len() - idx;
                t.text.truncate(idx);
                t.text.push_str(&format!(
                    "\n[... {dropped} bytes truncated by sharkgate ...]"
                ));
                budget = 0;
            } else {
                budget -= t.text.len();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_sanitised() {
        assert_eq!(
            exposed_name("pc", "unity.manage_scene"),
            "pc__unity_manage_scene"
        );
        assert!(exposed_name("pc", &"x".repeat(100)).len() <= 64);
    }
}
