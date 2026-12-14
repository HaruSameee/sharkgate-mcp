//! A PC upstream that is off must not stall tools/list: the local tools come
//! back within a couple of seconds, and keep doing so on later calls.

use std::{
    net::SocketAddr,
    time::{Duration, Instant},
};

use serde_json::{Value, json};
use sharkgate::{config::Config, server};

const TOKEN: &str = "dead-token-0123456789abcdefghijklmnopqrstuvwxyz";

/// Accepts TCP connections and never answers: like a host that is up at the
/// network level but whose MCP server hangs, the worst case for timeouts.
async fn black_hole() -> String {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((s, _)) = l.accept().await {
            held.push(s);
        }
    });
    format!("http://{addr}/mcp")
}

async fn start(dir: &std::path::Path, upstream_url: &str) -> String {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", l.local_addr().unwrap());
    unsafe { std::env::set_var("SG_TEST_DEAD_TOKEN", TOKEN) };
    let toml_text = format!(
        r#"
[server]
listen = "{listen}"
public_url = "{base}"
state_dir = "{state}"

[auth]
mode = "bearer"
token_env = "SG_TEST_DEAD_TOKEN"

[actions.disk_usage]
description = "Disk usage"
argv = ["echo", "disk ok"]
read_only = true

[upstreams.pc]
transport = "http"
url = "{upstream_url}"
allow = ["*"]
"#,
        listen = l.local_addr().unwrap(),
        state = dir.join("state").display(),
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

async fn rpc(base: &str, body: Value) -> Value {
    let r = reqwest::Client::new()
        .post(format!("{base}/mcp"))
        .bearer_auth(TOKEN)
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .header("mcp-protocol-version", "2025-06-18")
        .timeout(Duration::from_secs(30))
        .body(body.to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    serde_json::from_str(&r.text().await.unwrap()).unwrap()
}

fn names(v: &Value) -> Vec<String> {
    v["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_string())
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn tools_list_does_not_wait_for_a_dead_upstream() {
    let dir = tempfile::tempdir().unwrap();
    let base = start(dir.path(), &black_hole().await).await;
    let list = json!({"jsonrpc":"2.0","id":1,"method":"tools/list"});

    for round in 0..3 {
        let t = Instant::now();
        let v = rpc(&base, list.clone()).await;
        let took = t.elapsed();
        assert!(
            took < Duration::from_secs(3),
            "round {round}: tools/list took {took:?}"
        );
        let n = names(&v);
        assert!(
            n.contains(&"disk_usage".to_string()),
            "round {round}: {n:?}"
        );
        assert!(
            !n.iter().any(|x| x.starts_with("pc__")),
            "round {round}: {n:?}"
        );
    }

    // Once the background attempt has given up, calls to the upstream fail
    // straight away instead of waiting on timeouts again.
    tokio::time::sleep(Duration::from_secs(9)).await;
    let t = Instant::now();
    let v = rpc(
        &base,
        json!({"jsonrpc":"2.0","id":2,"method":"tools/call",
               "params":{"name":"pc__anything","arguments":{}}}),
    )
    .await;
    assert!(
        t.elapsed() < Duration::from_secs(2),
        "call took {:?}",
        t.elapsed()
    );
    assert_eq!(v["result"]["isError"], json!(true));
    let text = v["result"]["content"][0]["text"].as_str().unwrap();
    assert!(text.contains("offline"), "{text}");

    // local tools still work
    let v = rpc(
        &base,
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call",
               "params":{"name":"disk_usage","arguments":{}}}),
    )
    .await;
    assert_eq!(v["result"]["isError"], json!(false));
}
