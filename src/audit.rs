//! Append-only JSON Lines audit log of tool calls.

use std::path::Path;

use rmcp::model::JsonObject;
use serde_json::json;
use tokio::{io::AsyncWriteExt, sync::Mutex};

pub struct Audit {
    file: Option<Mutex<tokio::fs::File>>,
}

impl Audit {
    pub fn open(path: Option<&Path>) -> anyhow::Result<Self> {
        let file = match path {
            None => None,
            Some(p) => {
                if let Some(d) = p.parent() {
                    std::fs::create_dir_all(d)?;
                }
                let f = std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(p)?;
                Some(Mutex::new(tokio::fs::File::from_std(f)))
            }
        };
        Ok(Self { file })
    }

    /// Full record for a tool that runs arbitrary code: the whole input
    /// (the code) and the result text, so you can see afterwards exactly
    /// what ran on the machine and what it returned.
    pub async fn record_code(
        &self,
        tool: &str,
        args: &Option<JsonObject>,
        caller: Option<&str>,
        result: &rmcp::model::CallToolResult,
        ms: u128,
    ) {
        let ts = now();
        let input = args
            .as_ref()
            .map(|a| serde_json::Value::Object(a.clone()))
            .unwrap_or(serde_json::Value::Null);
        let mut input_s = input.to_string();
        let input_truncated = cap(&mut input_s, MAX_CODE_INPUT);
        let input = if input_truncated {
            serde_json::Value::String(input_s)
        } else {
            input
        };
        let mut out = String::new();
        for c in &result.content {
            if let rmcp::model::ContentBlock::Text(t) = c {
                out.push_str(&t.text);
                out.push('\n');
            }
        }
        let out_truncated = cap(&mut out, MAX_CODE_RESULT);
        let outcome = if result.is_error == Some(true) {
            "error"
        } else {
            "ok"
        };
        tracing::warn!(tool, caller, outcome, ms, "code tool call");
        let line = json!({
            "ts": ts, "tool": tool, "kind": "code", "caller": caller,
            "outcome": outcome, "ms": ms as u64,
            "input": input, "input_truncated": input_truncated,
            "result": out, "result_truncated": out_truncated,
        });
        self.write(line).await;
    }

    async fn write(&self, line: serde_json::Value) {
        if let Some(f) = &self.file {
            let mut f = f.lock().await;
            let _ = f.write_all(format!("{line}\n").as_bytes()).await;
            let _ = f.flush().await;
        }
    }

    pub async fn record(
        &self,
        tool: &str,
        args: &Option<JsonObject>,
        caller: Option<&str>,
        outcome: &str,
        ms: u128,
    ) {
        let ts = now();
        let mut a = args
            .as_ref()
            .map(|a| serde_json::Value::Object(a.clone()).to_string())
            .unwrap_or_default();
        cap(&mut a, 2000);
        tracing::info!(tool, caller, outcome, ms, "tool call");
        let line = json!({"ts": ts, "tool": tool, "args": a, "caller": caller, "outcome": outcome, "ms": ms as u64});
        self.write(line).await;
    }
}

const MAX_CODE_INPUT: usize = 256 * 1024;
const MAX_CODE_RESULT: usize = 64 * 1024;

fn now() -> String {
    time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_default()
}

/// Truncate to at most `max` bytes on a char boundary. Returns whether it cut.
fn cap(s: &mut String, max: usize) -> bool {
    if s.len() <= max {
        return false;
    }
    let mut i = max;
    while !s.is_char_boundary(i) {
        i -= 1;
    }
    s.truncate(i);
    s.push('…');
    true
}
