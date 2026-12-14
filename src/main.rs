use std::{io::BufRead, path::PathBuf};

use anyhow::Result;
use clap::{Parser, Subcommand};
use sharkgate::{config::Config, oauth, server, tools::Gateway};

#[derive(Parser)]
#[command(version, about = "Allowlist-only remote MCP gateway")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run the server.
    Serve {
        #[arg(short, long, default_value = "sharkgate.toml")]
        config: PathBuf,
    },
    /// Validate the config and print the tools it exposes.
    Check {
        #[arg(short, long, default_value = "sharkgate.toml")]
        config: PathBuf,
    },
    /// Connect to every upstream and list ALL its tools, marking which ones
    /// the allow/deny lists expose. Use this to write the lists.
    Probe {
        #[arg(short, long, default_value = "sharkgate.toml")]
        config: PathBuf,
    },
    /// Read a passphrase (or client secret) from stdin, print its Argon2 hash.
    HashPassphrase,
    /// Print a new random token (bearer tokens, client secrets).
    GenToken,
    /// Revoke every issued OAuth token (the server must be stopped).
    RevokeAll {
        #[arg(short, long, default_value = "sharkgate.toml")]
        config: PathBuf,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info,rmcp=warn".into()),
        )
        .init();
    match Cli::parse().cmd {
        Cmd::Serve { config } => server::serve(Config::load(&config)?).await,
        Cmd::Check { config } => {
            let cfg = Config::load(&config)?;
            println!("MCP URL to register in Claude: {}", cfg.resource_url());
            let gw = Gateway::new(cfg)?;
            for t in gw.all_tools().await {
                let a = t.annotations.clone().unwrap_or_default();
                let tag = if a.read_only_hint == Some(true) {
                    "read-only"
                } else if a.destructive_hint == Some(true) {
                    "DESTRUCTIVE"
                } else {
                    "write"
                };
                println!("  {:<40} {tag}", t.name);
            }
            Ok(())
        }
        Cmd::Probe { config } => {
            let gw = Gateway::new(Config::load(&config)?)?;
            for (name, res) in gw.probe_upstreams().await {
                println!("[{name}]");
                match res {
                    Ok(tools) => {
                        for (t, tag, desc) in tools {
                            println!("  {t:<32} {tag:<11} {desc}");
                        }
                    }
                    Err(e) => println!("  (offline: {e:#})"),
                }
            }
            Ok(())
        }
        Cmd::HashPassphrase => {
            eprintln!("Type the passphrase and press Enter (input is read from stdin):");
            let mut line = String::new();
            std::io::stdin().lock().read_line(&mut line)?;
            let p = line.trim_end_matches(['\r', '\n']);
            if p.chars().count() < 12 {
                anyhow::bail!("use at least 12 characters");
            }
            println!("{}", oauth::hash_secret(p)?);
            Ok(())
        }
        Cmd::GenToken => {
            println!("{}", oauth::random_token(""));
            Ok(())
        }
        Cmd::RevokeAll { config } => {
            let cfg = Config::load(&config)?;
            let f = cfg.server.state_dir.join("oauth-state.json");
            if f.exists() {
                let mut v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&f)?)?;
                v["tokens"] = serde_json::json!({});
                std::fs::write(&f, serde_json::to_vec_pretty(&v)?)?;
            }
            println!("all tokens revoked; Claude will ask you to sign in again");
            Ok(())
        }
    }
}
