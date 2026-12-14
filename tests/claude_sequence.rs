//! Claude's connector request sequence over raw HTTP:
//! initialize -> notifications/initialized -> tools/list (-> tools/call),
//! including a tools/list that carries a session id the server no longer
//! knows (Claude can reuse one long after the server's idle timeout).

use std::net::SocketAddr;

use serde_json::{Value, json};
use sharkgate::{config::Config, server};

const TOKEN: &str = "seq-token-0123456789abcdefghijklmnopqrstuvwxyz";

async fn start(dir: &std::path::Path) -> String {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", l.local_addr().unwrap());
    unsafe { std::env::set_var("SG_TEST_SEQ_TOKEN", TOKEN) };
    let log = dir.join("app.log");
    std::fs::write(&log, "line one\n").unwrap();
    let toml_text = format!(
        r#"
[server]
listen = "{listen}"
public_url = "{base}"
state_dir = "{state}"

[auth]
mode = "bearer"
token_env = "SG_TEST_SEQ_TOKEN"

[actions.disk_usage]
description = "Disk usage"
argv = ["echo", "disk ok"]
read_only = true

[actions.server_status]
description = "Status of one service"
argv = ["echo", "{{unit}}"]
read_only = true
[actions.server_status.params.unit]
description = "Service name"
pattern = "(sharkgate|cloudflared)"
required = true

[logs.app]
kind = "file"
path = "{log}"
"#,
        listen = l.local_addr().unwrap(),
        state = dir.join("state").display(),
        log = log.display(),
    );
    let cfg: Config = toml::from_str(&toml_text).unwrap();
    cfg.validate().unwrap();
    let app = server::build(cfg).unwrap();
    tokio::spawn(async move {
        axum::serve(
            l,
            app.router
                .into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });
    base
}

/// POST one JSON-RPC message the way Claude does; returns (status, session id, body).
async fn post(
    base: &str,
    body: Value,
    session: Option<&str>,
) -> (u16, Option<String>, Option<Value>) {
    let mut req = reqwest::Client::new()
        .post(format!("{base}/mcp"))
        .bearer_auth(TOKEN)
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .header("mcp-protocol-version", "2025-06-18");
    if let Some(s) = session {
        req = req.header("mcp-session-id", s);
    }
    let r = req.body(body.to_string()).send().await.unwrap();
    let status = r.status().as_u16();
    let sid = r
        .headers()
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let ct = r
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let text = r.text().await.unwrap();
    let json = if ct.starts_with("application/json") {
        serde_json::from_str(&text).ok()
    } else {
        // text/event-stream: take the last non-empty data line
        text.lines()
            .filter_map(|l| l.strip_prefix("data:"))
            .map(str::trim)
            .filter(|d| !d.is_empty())
            .last()
            .and_then(|d| serde_json::from_str(d).ok())
    };
    (status, sid, json)
}

fn tool_names(v: &Value) -> Vec<String> {
    v["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_string())
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn claude_sequence_lists_and_calls_tools() {
    let dir = tempfile::tempdir().unwrap();
    let base = start(dir.path()).await;

    let (st, sid, init) = post(
        &base,
        json!({"jsonrpc":"2.0","id":0,"method":"initialize","params":{
            "protocolVersion":"2025-06-18","capabilities":{},
            "clientInfo":{"name":"claude-ai","version":"0.1.0"}}}),
        None,
    )
    .await;
    assert_eq!(st, 200);
    let init = init.expect("initialize result is JSON");
    assert!(init["result"]["instructions"].is_string());

    let (st, _, _) = post(
        &base,
        json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
        sid.as_deref(),
    )
    .await;
    assert!(st == 200 || st == 202, "initialized notification: {st}");

    let (st, _, list) = post(
        &base,
        json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}),
        sid.as_deref(),
    )
    .await;
    assert_eq!(st, 200);
    let names = tool_names(&list.unwrap());
    for n in ["disk_usage", "server_status", "read_log"] {
        assert!(names.contains(&n.to_string()), "{n} missing from {names:?}");
    }

    let (st, _, call) = post(
        &base,
        json!({"jsonrpc":"2.0","id":2,"method":"tools/call",
               "params":{"name":"disk_usage","arguments":{}}}),
        sid.as_deref(),
    )
    .await;
    assert_eq!(st, 200);
    let call = call.unwrap();
    assert_eq!(call["result"]["isError"], json!(false));
    assert!(
        call["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("disk ok")
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn tools_list_with_a_stale_session_id_still_works() {
    let dir = tempfile::tempdir().unwrap();
    let base = start(dir.path()).await;
    // An id from an earlier session that the server has long forgotten
    // (rmcp drops idle sessions after 5 minutes). With server-side sessions
    // this was a 404, which Claude reported as "listing tools failed".
    let (st, _, list) = post(
        &base,
        json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}),
        Some("091b8e89-65b8-49f2-a48d-d6ea3b3a32a2"),
    )
    .await;
    assert_eq!(st, 200, "stale session id must not fail tools/list");
    assert!(tool_names(&list.unwrap()).contains(&"disk_usage".to_string()));

    // and without any session id at all
    let (st, _, list) = post(
        &base,
        json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}),
        None,
    )
    .await;
    assert_eq!(st, 200);
    assert!(tool_names(&list.unwrap()).contains(&"read_log".to_string()));
}
