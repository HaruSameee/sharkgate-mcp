//! Running fixed programs: no shell, cleared environment, timeout that kills
//! the whole process group, bounded output.

use std::{
    collections::{BTreeMap, HashMap, VecDeque},
    path::PathBuf,
    process::Stdio,
    sync::Arc,
    time::{Duration, Instant},
};

use serde_json::{Map, Value};
use tokio::{io::AsyncReadExt, process::Command, sync::Mutex};

use crate::config::ActionConfig;

#[derive(Debug, Clone)]
pub struct ExecResult {
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    pub output: String,
    pub dropped_bytes: usize,
    pub elapsed_ms: u128,
}

impl ExecResult {
    pub fn success(&self) -> bool {
        !self.timed_out && self.exit_code == Some(0)
    }

    pub fn render(&self) -> String {
        let status = if self.timed_out {
            "timed out (process group killed)".to_string()
        } else {
            match self.exit_code {
                Some(c) => format!("exit code {c}"),
                None => "killed by signal".into(),
            }
        };
        let mut s = format!("[{status}, {} ms]\n", self.elapsed_ms);
        if self.dropped_bytes > 0 {
            s.push_str(&format!(
                "[... {} earlier bytes omitted ...]\n",
                self.dropped_bytes
            ));
        }
        s.push_str(&self.output);
        s
    }
}

/// Keeps only the last `cap` bytes.
struct Tail {
    buf: VecDeque<u8>,
    cap: usize,
    dropped: usize,
}

impl Tail {
    fn new(cap: usize) -> Self {
        Self {
            buf: VecDeque::new(),
            cap,
            dropped: 0,
        }
    }
    fn push(&mut self, data: &[u8]) {
        self.buf.extend(data);
        while self.buf.len() > self.cap {
            self.buf.pop_front();
            self.dropped += 1;
        }
    }
}

pub(crate) fn base_env() -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();
    // Only what ordinary tools need to start. Secrets (tokens, keys) are
    // never inherited; pass extra variables explicitly with `env`.
    const KEEP: &[&str] = &[
        // both
        "PATH",
        "LANG",
        "LC_ALL",
        "TZ",
        "TEMP",
        "TMP",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "NO_PROXY",
        "http_proxy",
        "https_proxy",
        "no_proxy",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
        // unix
        "HOME",
        "USER",
        "LOGNAME",
        "XDG_RUNTIME_DIR",
        // windows
        "USERPROFILE",
        "USERNAME",
        "USERDOMAIN",
        "COMPUTERNAME",
        "HOMEDRIVE",
        "HOMEPATH",
        "SystemRoot",
        "SystemDrive",
        "WINDIR",
        "ComSpec",
        "PATHEXT",
        "OS",
        "APPDATA",
        "LOCALAPPDATA",
        "ProgramData",
        "ProgramFiles",
        "ProgramFiles(x86)",
        "ProgramW6432",
        "CommonProgramFiles",
        "NUMBER_OF_PROCESSORS",
        "PROCESSOR_ARCHITECTURE",
    ];
    for k in KEEP.iter().copied() {
        if let Ok(v) = std::env::var(k) {
            env.insert(k.to_string(), v);
        }
    }
    env
}

pub async fn run_argv(
    argv: &[String],
    cwd: Option<&PathBuf>,
    extra_env: &BTreeMap<String, String>,
    timeout: Duration,
    max_output: usize,
) -> std::io::Result<ExecResult> {
    let started = Instant::now();
    let mut cmd = Command::new(&argv[0]);
    cmd.args(&argv[1..])
        .env_clear()
        .envs(base_env())
        .envs(extra_env)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    if let Some(d) = cwd {
        cmd.current_dir(d);
    }
    #[cfg(unix)]
    cmd.process_group(0);
    #[cfg(windows)]
    {
        // CREATE_NO_WINDOW
        cmd.creation_flags(0x0800_0000);
    }
    let mut child = cmd.spawn()?;
    let pid = child.id();
    let tail = Arc::new(Mutex::new(Tail::new(max_output)));
    let mut readers = Vec::new();
    for mut stream in [
        child
            .stdout
            .take()
            .map(|s| Box::new(s) as Box<dyn tokio::io::AsyncRead + Unpin + Send>),
        child
            .stderr
            .take()
            .map(|s| Box::new(s) as Box<dyn tokio::io::AsyncRead + Unpin + Send>),
    ]
    .into_iter()
    .flatten()
    {
        let tail = tail.clone();
        readers.push(tokio::spawn(async move {
            let mut buf = [0u8; 8192];
            loop {
                match stream.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => tail.lock().await.push(&buf[..n]),
                }
            }
        }));
    }
    let (exit_code, timed_out) = match tokio::time::timeout(timeout, child.wait()).await {
        Ok(Ok(st)) => (st.code(), false),
        Ok(Err(e)) => return Err(e),
        Err(_) => {
            kill_tree(pid, &mut child).await;
            (None, true)
        }
    };
    for r in readers {
        // a grandchild may keep the pipe open; don't wait forever
        let _ = tokio::time::timeout(Duration::from_secs(2), r).await;
    }
    let t = tail.lock().await;
    let bytes: Vec<u8> = t.buf.iter().copied().collect();
    Ok(ExecResult {
        exit_code,
        timed_out,
        output: String::from_utf8_lossy(&bytes).into_owned(),
        dropped_bytes: t.dropped,
        elapsed_ms: started.elapsed().as_millis(),
    })
}

async fn kill_tree(pid: Option<u32>, child: &mut tokio::process::Child) {
    #[cfg(unix)]
    if let Some(pid) = pid {
        // negative pid = the whole process group we created
        unsafe {
            libc::kill(-(pid as i32), libc::SIGKILL);
        }
    }
    #[cfg(windows)]
    if let Some(pid) = pid {
        let _ = Command::new("taskkill")
            .args(["/T", "/F", "/PID", &pid.to_string()])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .await;
    }
    let _ = child.kill().await;
}

/// Validate arguments against the action's parameter specs and build argv.
pub fn build_argv(action: &ActionConfig, args: &Map<String, Value>) -> Result<Vec<String>, String> {
    for k in args.keys() {
        if !action.params.contains_key(k) {
            return Err(format!("unknown parameter `{k}`"));
        }
    }
    let mut values: HashMap<&str, String> = HashMap::new();
    for (name, spec) in &action.params {
        let v = match args.get(name) {
            None | Some(Value::Null) => match &spec.default {
                Some(d) => d.clone(),
                None if spec.required => return Err(format!("missing parameter `{name}`")),
                None => String::new(),
            },
            Some(Value::String(s)) => s.clone(),
            Some(Value::Number(n)) => n.to_string(),
            Some(Value::Bool(b)) => b.to_string(),
            Some(_) => return Err(format!("parameter `{name}` must be a string")),
        };
        if !v.is_empty() || spec.required {
            let re =
                regex::Regex::new(&format!("^(?:{})$", spec.pattern)).expect("validated at load");
            if !re.is_match(&v) {
                return Err(format!(
                    "parameter `{name}` does not match /{}/",
                    spec.pattern
                ));
            }
            if v.starts_with('-') {
                return Err(format!("parameter `{name}` must not start with `-`"));
            }
            if v.contains('\0') {
                return Err(format!("parameter `{name}` contains NUL"));
            }
        }
        values.insert(name.as_str(), v);
    }
    let ph = regex::Regex::new(r"\{([a-z0-9_]+)\}").unwrap();
    let mut out = Vec::new();
    for a in &action.argv {
        // An argv element that is exactly one empty optional placeholder is dropped.
        if let Some(c) = ph.captures(a)
            && c.get(0).unwrap().as_str() == a
            && values.get(&c[1]).map(|v| v.is_empty()).unwrap_or(false)
        {
            continue;
        }
        let replaced = ph.replace_all(a, |c: &regex::Captures| {
            values.get(&c[1]).cloned().unwrap_or_default()
        });
        out.push(replaced.into_owned());
    }
    Ok(out)
}

// ------------------------------------------------------------ jobs ----

#[derive(Debug, Clone)]
pub enum JobState {
    Running,
    Done(ExecResult),
    Failed(String),
}

#[derive(Debug, Clone)]
pub struct Job {
    pub id: String,
    pub action: String,
    pub started: Instant,
    pub state: JobState,
}

#[derive(Default)]
pub struct Jobs {
    jobs: Mutex<VecDeque<Job>>,
}

impl Jobs {
    pub async fn start(
        self: &Arc<Self>,
        action: String,
        fut: impl Future<Output = std::io::Result<ExecResult>> + Send + 'static,
    ) -> String {
        let id = crate::oauth::random_token("job_")[..16].to_string();
        {
            let mut j = self.jobs.lock().await;
            j.push_back(Job {
                id: id.clone(),
                action,
                started: Instant::now(),
                state: JobState::Running,
            });
            while j.len() > 50 {
                // drop the oldest finished job
                if let Some(pos) = j.iter().position(|x| !matches!(x.state, JobState::Running)) {
                    j.remove(pos);
                } else {
                    break;
                }
            }
        }
        let me = self.clone();
        let jid = id.clone();
        tokio::spawn(async move {
            let res = fut.await;
            let mut j = me.jobs.lock().await;
            if let Some(job) = j.iter_mut().find(|x| x.id == jid) {
                job.state = match res {
                    Ok(r) => JobState::Done(r),
                    Err(e) => JobState::Failed(e.to_string()),
                };
            }
        });
        id
    }

    pub async fn get(&self, id: &str) -> Option<Job> {
        self.jobs.lock().await.iter().find(|j| j.id == id).cloned()
    }

    pub async fn list(&self) -> Vec<Job> {
        self.jobs.lock().await.iter().cloned().collect()
    }

    pub async fn running(&self, action: &str) -> bool {
        self.jobs
            .lock()
            .await
            .iter()
            .any(|j| j.action == action && matches!(j.state, JobState::Running))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ParamConfig;
    use serde_json::json;

    fn action() -> ActionConfig {
        let mut params = BTreeMap::new();
        params.insert(
            "branch".into(),
            ParamConfig {
                description: "b".into(),
                pattern: "[a-z0-9/_.-]{1,40}".into(),
                required: true,
                default: None,
            },
        );
        params.insert(
            "lines".into(),
            ParamConfig {
                description: "n".into(),
                pattern: "[0-9]{1,4}".into(),
                required: false,
                default: None,
            },
        );
        ActionConfig {
            description: "d".into(),
            argv: vec![
                "git".into(),
                "checkout".into(),
                "{branch}".into(),
                "{lines}".into(),
            ],
            cwd: None,
            env: BTreeMap::new(),
            params,
            timeout_secs: 5,
            max_output_bytes: 100,
            read_only: false,
            destructive: false,
            background: false,
        }
    }

    #[test]
    fn builds_argv_and_drops_empty_optional() {
        let a = action();
        let v = build_argv(&a, json!({"branch": "main"}).as_object().unwrap()).unwrap();
        assert_eq!(v, vec!["git", "checkout", "main"]);
    }

    #[test]
    fn rejects_injection_attempts() {
        let a = action();
        for bad in ["main; rm -rf /", "$(id)", "-fdx", "a b"] {
            let r = build_argv(&a, json!({"branch": bad}).as_object().unwrap());
            assert!(r.is_err(), "{bad} should be rejected, got {r:?}");
        }
        assert!(build_argv(&a, json!({"branch": "x", "evil": "1"}).as_object().unwrap()).is_err());
        assert!(build_argv(&a, json!({}).as_object().unwrap()).is_err());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn timeout_kills_and_output_is_bounded() {
        let r = run_argv(
            &[
                "sh".into(),
                "-c".into(),
                "yes hello | head -c 5000; sleep 30".into(),
            ],
            None,
            &BTreeMap::new(),
            Duration::from_millis(500),
            100,
        )
        .await
        .unwrap();
        assert!(r.timed_out);
        assert!(r.output.len() <= 100);
        assert!(r.dropped_bytes >= 4900);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn env_is_cleared() {
        unsafe { std::env::set_var("SHARKGATE_SECRET_TEST", "leak") };
        let r = run_argv(
            &["env".into()],
            None,
            &BTreeMap::new(),
            Duration::from_secs(5),
            10_000,
        )
        .await
        .unwrap();
        assert!(r.success());
        assert!(!r.output.contains("leak"));
    }
}
