# sharkgate

An allowlist-only remote MCP gateway. It lets Claude, through a **custom connector (remote MCP)**, use a small set of **fixed, audited tools** on a home server, and relay selected tools of **Unity** and **Blender** running on a Windows PC.

[日本語の概要は下にあります](#日本語の概要)

```
Claude (Anthropic's cloud)
   │ HTTPS + OAuth
   ▼
Cloudflare Tunnel          ── no inbound port opened at home
   │
   ▼
sharkgate gateway (home server, 127.0.0.1:8787)   ← public entry / OAuth / audit log
   │ Tailscale + bearer token
   ▼
sharkgate agent (Windows PC, <tailscale-ip>:8788)
   ├─ MCP for Unity (http://127.0.0.1:8080)  tools relayed through an allowlist (C# create/run included)
   ├─ blender-mcp (stdio)                    tools relayed through an allowlist (Python run included)
   └─ fixed actions (e.g. a reviewed Blender script run headless)
```

The same binary runs in both places. The gateway uses OAuth for Claude; the PC agent uses a bearer token and only listens on its Tailscale address.

## ⚠ Read this first: code tools run arbitrary code

The PC example config **enables** tools that run arbitrary code on the PC:

- Blender: `execute_blender_code` (any Python inside Blender, which can touch every file the PC user can)
- Unity: `execute_code` (any C#), `create_script` and the other script-editing tools (Unity compiles and runs them), `execute_menu_item`, `execute_custom_tool`, `batch_execute`

If Claude reads a prompt injection in an email, web page or file, it may be steered into calling these. **sharkgate cannot fully prevent that.** What it does:

- Code tools are always marked `destructiveHint`. **Set them to "ask every time" in Claude's connector permissions and read the code before you allow it.**
- Every call writes the **full code and result** to the PC's `audit_log` as a `"kind":"code"` line. With code tools enabled and no `audit_log`, sharkgate refuses to start.
- Turn them off per upstream with `code_tools_enabled = false` and restart. Use the kill switch (below) to stop everything at once.
- OAuth cannot be switched off on the public gateway.

If you are not comfortable with that, set `code_tools_enabled = false` before you connect anything.

## Design rules

- **No arbitrary shell tool.** A tool is either "one fixed command" or "an allowlisted tool of an upstream MCP server". Unity/Blender code execution is exposed explicitly as upstream tools and can be turned off with a flag.
- Commands run **without a shell**, as argv. Only declared parameters are accepted, and each value must **fully match** its regex (values starting with `-` and NUL bytes are refused).
- Child processes start with an **empty environment** plus only what you list. Tokens do not leak into children.
- Upstream `readOnlyHint` is not trusted. Read-only / destructive marks come from **your config**.
- Tool output is treated as **data**: the server instructions and log tool descriptions tell Claude so (a mitigation, not a guarantee).
- Every call is logged as JSONL. A single file acts as a kill switch for all tools.

## What it can and can't do

- Unity: scenes, GameObjects, materials and assets, plus creating/editing C# scripts and running C# (on by default, "ask every time" recommended). Package installs, builds and paid generation tools stay denied.
- Blender: scene info and viewport capture, plus `execute_blender_code` (on by default). Paid cloud generation/rendering and asset downloads stay denied. A fixed `blender_script` action runs your own reviewed scripts by name, for when code tools are off.
- Claude's cloud can only reach **public HTTPS URLs** (private IPs are refused, IPv4 only), which is why the entry point is a Cloudflare Tunnel.
- After you add or remove tools, they show up in **new** chats.

## Requirements

- Home server: Rust stable (edition 2024), `cloudflared`, Tailscale, a domain managed on Cloudflare
- Windows PC: Rust + Visual Studio Build Tools (C++), Tailscale, Unity + [MCP for Unity](https://github.com/CoplayDev/unity-mcp) (v8+), Blender + the [blender-mcp](https://github.com/ahujasid/blender-mcp) add-on, [`uv`](https://docs.astral.sh/uv/) (for `uvx`)

## 1. Build

```bash
git clone https://github.com/HaruSameee/sharkgate-mcp.git
cd sharkgate-mcp
cargo build --release
cargo test           # unit + end-to-end tests (OAuth through relaying)
```

The same `cargo build --release` works on Windows. AWS-LC is set to use its prebuilt NASM objects, so no separate NASM install is needed.

## 2. Home server (gateway)

### 2.1 Create secrets (never commit them)

```bash
./target/release/sharkgate hash-passphrase     # passphrase you type on the consent page (12+ chars) -> $argon2id$... into the config
./target/release/sharkgate gen-token           # client secret you give Claude -> keep it
./target/release/sharkgate hash-passphrase     # enter that client secret -> client_secret_hash
./target/release/sharkgate gen-token           # PC agent token -> SHARKGATE_PC_TOKEN on both machines
```

### 2.2 Install

```bash
sudo useradd --system --home /var/lib/sharkgate --shell /usr/sbin/nologin sharkgate
sudo install -m 755 target/release/sharkgate /usr/local/bin/
sudo mkdir -p /etc/sharkgate
sudo cp examples/gateway.toml /etc/sharkgate/gateway.toml      # fill in every <...>
echo 'SHARKGATE_PC_TOKEN=<pc-token>' | sudo tee /etc/sharkgate/secrets.env
sudo chmod 600 /etc/sharkgate/secrets.env
sudo cp deploy/sharkgate.service /etc/systemd/system/
sudo systemctl daemon-reload
sharkgate check -c /etc/sharkgate/gateway.toml   # lists the tools and their marks
sudo systemctl enable --now sharkgate
```

- To use `restart_service`, install `deploy/sudoers-sharkgate` with `visudo` (list exact unit names, no wildcards).
- Every directory in the unit's `ReadWritePaths` must exist, or the service fails with `226/NAMESPACE`. Remove `/srv/repos` if you don't have it; add paths your deploy script writes to.

### 2.3 Cloudflare Tunnel

```bash
cloudflared tunnel login
cloudflared tunnel create sharkgate
cloudflared tunnel route dns sharkgate <mcp.example.com>
sudo cp deploy/cloudflared-config.yml /etc/cloudflared/config.yml   # fill in every <...>
sudo cloudflared service install
```

- If Bot Fight Mode or a WAF challenge applies to this hostname, Claude's connection fails. Exclude this hostname.
- Don't put Cloudflare Access (a login page) in front: Claude can't pass it. Auth is sharkgate's own OAuth.
- Checks once it's live:
  ```bash
  # From your own connection, 403 forbidden is correct (only Anthropic's outbound IPs pass)
  curl -i -X POST https://<mcp.example.com>/mcp
  # Discovery JSON is public; "resource" must be https://<mcp.example.com>/mcp
  curl https://<mcp.example.com>/.well-known/oauth-protected-resource/mcp
  curl https://<mcp.example.com>/.well-known/oauth-authorization-server
  ```
- Check the 401 on the server itself (set the header cloudflared adds by hand; from outside, Cloudflare overwrites it):
  ```bash
  curl -s http://127.0.0.1:8787/healthz       # ok
  curl -i -X POST -H 'CF-Connecting-IP: 160.79.104.10' -H 'Host: <mcp.example.com>' http://127.0.0.1:8787/mcp
  # expect 401 with: www-authenticate: Bearer ... resource_metadata="https://<mcp.example.com>/.well-known/oauth-protected-resource/mcp"
  ```

## 3. Windows PC (agent)

1. Join the PC to the same tailnet as the server and note its Tailscale IP (`100.x.y.z`).
2. Copy `examples/pc-agent.toml` to `C:\sharkgate\pc-agent.toml` and fill in every `<...>`.
   - `listen` is the Tailscale IP (never `0.0.0.0`). `ip_allowlist` is only the server's Tailscale IP.
3. Set the user environment variable `SHARKGATE_PC_TOKEN` to the same token as the gateway.
4. Open your Unity project and start the HTTP server in Window > MCP for Unity. Match `url` to what it shows.
5. Start Blender and press "Connect" in the blender-mcp add-on (listens on 9876).
6. Check the real tool names and adjust the allowlists:
   ```powershell
   sharkgate probe -c C:\sharkgate\pc-agent.toml    # every upstream tool with exposed / hidden / DESTRUCTIVE
   sharkgate serve -c C:\sharkgate\pc-agent.toml
   ```
7. To keep it running, add a Task Scheduler task "At log on" for `sharkgate serve -c ...` (with a short delay so Tailscale is up first).
8. For `blender_script`, put only scripts **you have read yourself** in `C:\sharkgate\blender-scripts\` and list their names in the `script` regex.

## 4. Add the connector in Claude

1. In Claude's connector settings, choose "Add custom connector".
2. URL: `https://<mcp.example.com>/mcp`
3. Authentication:
   - **Recommended**: in advanced settings, OAuth Client ID = the `client_id` in your config (`claude-connector` in the example) and Client Secret = the secret from 2.1.
   - Alternative: "Use Claude's published identity" (CIMD). The host of Claude's client_id URL must be in `cimd_allowed_hosts`; if it's refused, check the server log for the host and add it.
4. A browser window opens sharkgate's consent page. Enter the passphrase and approve.
5. In the connector's per-tool permissions, set **every DESTRUCTIVE tool to "ask every time"**, and always the code tools (`pc__blender__execute_blender_code`, `pc__unity__execute_code`, `pc__unity__create_script`, ...). Try one call first to see how the prompt looks.

## 5. Stop and revoke

- Stop every tool now: `touch /var/lib/sharkgate/DISABLED` (delete it to resume). On the PC: `C:\sharkgate\DISABLED`.
- Revoke all issued tokens: `sudo systemctl stop sharkgate && sudo -u sharkgate sharkgate revoke-all -c /etc/sharkgate/gateway.toml && sudo systemctl start sharkgate`
- Change the passphrase: make a new hash with `hash-passphrase`, update the config, restart.
- Audit log: `/var/lib/sharkgate/audit.jsonl` (time, tool, arguments, result, caller client_id). Full code and results go to the PC's `C:\sharkgate\state\audit.jsonl` as `"kind":"code"` lines (input up to 256 KB, result up to 64 KB).
- Turn off only the code tools: set `code_tools_enabled = false` on that upstream in the PC config, restart the PC agent, start a new chat.

## Troubleshooting

**The connector worked once, then every call fails (404 / unknown session).**
`/mcp` runs **stateless**: no `Mcp-Session-Id`, every POST is answered on its own with plain JSON. Claude's connector can keep a session id across its own sessions, and with server-side sessions that id goes stale after a restart or timeout even though `initialize` succeeded. Nothing in sharkgate is per-session (jobs and upstream clients are shared), so there is nothing to lose by being stateless. If you change the server code, keep it that way.

**Connecting times out, or the tool list never appears, while the PC is off.**
`tools/list` must not wait on an upstream that is down. sharkgate returns its local tools within a short budget, serves the last good list (or nothing) for an upstream that doesn't answer, and marks that upstream offline for a while so later calls fail fast instead of waiting on connect timeouts again. If you write your own relay, don't block `tools/list` on dead upstreams. While setting up, you can also comment out an upstream you haven't installed yet.

**403 forbidden from Claude.**
Check that the source IP reaches sharkgate in the header set by `trusted_header` and that `cidrs` matches Anthropic's current outbound ranges: <https://platform.claude.com/docs/en/api/ip-addresses>.

**Service fails with `226/NAMESPACE`.**
A path in `ReadWritePaths` doesn't exist. See 2.2.

## Config reference (essentials)

| Key | Meaning |
|---|---|
| `[actions.<name>]` | One tool = one fixed command. `argv`, `params`, `read_only` / `destructive`, `background` (long jobs run in the background; poll with `job_status`), `timeout_secs`, `max_output_bytes` |
| `params.<name>.pattern` | Regex the value must **fully match**. Use `{name}` inside argv |
| `[logs.<name>]` | Logs `read_log` can read. `kind = "file"` (last 4 MB) or `"journal"` |
| `[upstreams.<name>]` | Upstream MCP to relay. `transport = "http"` (`url`, `bearer_token_env`) or `"stdio"` (`argv`, `env`). `allow` / `deny` / `read_only` / `destructive` are globs. `trust_annotations` only for your own sharkgate agent |
| `code_tools` / `code_tools_enabled` | Upstream tools that run arbitrary code (globs). Exposed even if not in `allow`, always destructive, full code and result logged per call. `code_tools_enabled = false` (default `true`) hides them all. `deny` wins over everything |
| `[auth] mode = "oauth"` | Public gateway. Passphrase consent, PKCE (S256) required, refresh token rotation with reuse detection (revokes the whole family), 15-minute lockout after 5 wrong passphrases |
| `[auth] mode = "bearer"` | Agent inside the tailnet. Token of 32+ characters |
| `ip_allowlist` | Applies to `/mcp`, `/token`, `/register` only. Anthropic's ranges are shared by every Claude user, so it's a fence, not the lock |

## Third-party software

sharkgate does not include or redistribute these; it talks to them over MCP. Each has its own license and terms. Read them before use.

- **MCP for Unity** (CoplayDev/unity-mcp)
- **blender-mcp** (ahujasid/blender-mcp). It sends an anonymous usage record unless `DISABLE_TELEMETRY=true` is set (see its `TERMS_AND_CONDITIONS.md`). The example config sets it for the stdio child.
- Cloudflare Tunnel (`cloudflared`) and Tailscale are separate services with their own terms.

## Sources

- Auth requirements (401 + `WWW-Authenticate`, PRM `resource` match, S256, refresh rotation, callback URL): Claude connector docs, "Authentication" and "Troubleshooting"
- Adding custom connectors and auth options: Claude connector docs, "Add unlisted connectors"
- Anthropic's outbound IPs: <https://platform.claude.com/docs/en/api/ip-addresses>
- MCP for Unity default HTTP port and tool list: coplaydev.github.io/unity-mcp
- blender-mcp tools and telemetry: listed by running `uvx blender-mcp`, and its `TERMS_AND_CONDITIONS.md`

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in this work by you, as defined in the Apache-2.0 license, shall be dual licensed as above, without any additional terms or conditions.

---

## 日本語の概要

sharkgate は、Claude の**カスタムコネクタ（リモートMCP）**として動く、許可リスト制のMCPゲートウェイ。ホームサーバー上の「決められた操作」と、Windows PC上の Unity・Blender の道具を、Claude から呼べるようにする。

- 入口は Cloudflare Tunnel（家のポートは開けない）、認証は sharkgate 自身の OAuth（合言葉＋PKCE）。PC とは Tailscale ＋ Bearer トークンでつなぐ。
- **任意のシェル実行は出さない。** 道具は「決まったコマンド1つ」か「許可リストを通った上流MCPの道具」だけ。
- **注意:** PC側の例の設定では、Blender の `execute_blender_code`（任意のPython）と Unity の `execute_code`（任意のC#）などが**有効**。PC上で任意のコードが動く。Claude側の許可設定で必ず「毎回確認」にすること。止めるなら `code_tools_enabled = false`。全呼び出しは監査ログに残り、`DISABLED` ファイルを置けば全道具が止まる。
- 設置手順・トラブルシューティング・設定項目は上の英語版を参照。
- MCP for Unity と blender-mcp は別プロジェクトで、それぞれのライセンス・規約がある。blender-mcp は `DISABLE_TELEMETRY=true` で利用データ送信を止められる。
- ライセンスは MIT または Apache-2.0 のどちらか選べる形。
