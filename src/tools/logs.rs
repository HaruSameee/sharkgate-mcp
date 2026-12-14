//! Read-only access to allowlisted logs.

use std::{collections::BTreeMap, io::SeekFrom, time::Duration};

use tokio::io::{AsyncReadExt, AsyncSeekExt};

use crate::config::LogSource;

const MAX_SCAN_BYTES: u64 = 4 * 1024 * 1024;

pub async fn read_log(
    sources: &BTreeMap<String, LogSource>,
    name: &str,
    lines: usize,
    contains: Option<&str>,
    max_output: usize,
) -> Result<String, String> {
    let src = sources.get(name).ok_or_else(|| {
        format!(
            "unknown log `{name}`; available: {}",
            sources.keys().cloned().collect::<Vec<_>>().join(", ")
        )
    })?;
    let lines = lines.clamp(1, 2000);
    let text = match src {
        LogSource::File { path } => {
            let mut f = tokio::fs::File::open(path)
                .await
                .map_err(|e| format!("open: {e}"))?;
            let len = f.metadata().await.map_err(|e| e.to_string())?.len();
            let start = len.saturating_sub(MAX_SCAN_BYTES);
            f.seek(SeekFrom::Start(start))
                .await
                .map_err(|e| e.to_string())?;
            let mut buf = Vec::new();
            f.read_to_end(&mut buf).await.map_err(|e| e.to_string())?;
            let mut s = String::from_utf8_lossy(&buf).into_owned();
            if start > 0 {
                // drop the partial first line
                if let Some(i) = s.find('\n') {
                    s.drain(..=i);
                }
            }
            s
        }
        LogSource::Journal { unit } => {
            let n = if contains.is_some() {
                (lines * 20).min(50_000)
            } else {
                lines
            };
            let argv = vec![
                "journalctl".to_string(),
                "-u".into(),
                unit.clone(),
                "-n".into(),
                n.to_string(),
                "--no-pager".into(),
                "-o".into(),
                "short-iso".into(),
            ];
            let r = super::exec::run_argv(
                &argv,
                None,
                &BTreeMap::new(),
                Duration::from_secs(20),
                8 * 1024 * 1024,
            )
            .await
            .map_err(|e| format!("journalctl: {e}"))?;
            r.output
        }
    };
    let selected: Vec<&str> = text
        .lines()
        .filter(|l| contains.map(|c| l.contains(c)).unwrap_or(true))
        .collect();
    let take = selected.len().saturating_sub(lines);
    let mut out = selected[take..].join("\n");
    if out.len() > max_output {
        let cut = out.len() - max_output;
        let mut idx = cut;
        while !out.is_char_boundary(idx) {
            idx += 1;
        }
        out = format!("[... {} bytes omitted ...]\n{}", idx, &out[idx..]);
    }
    if out.is_empty() {
        out = "(no matching lines)".into();
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn tails_and_filters() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("a.log");
        let body: String = (0..100)
            .map(|i| format!("line {i} {}\n", if i % 2 == 0 { "even" } else { "odd" }))
            .collect();
        std::fs::write(&p, body).unwrap();
        let mut m = BTreeMap::new();
        m.insert("app".to_string(), LogSource::File { path: p });
        let out = read_log(&m, "app", 3, None, 10_000).await.unwrap();
        assert_eq!(out, "line 97 odd\nline 98 even\nline 99 odd");
        let out = read_log(&m, "app", 2, Some("even"), 10_000).await.unwrap();
        assert_eq!(out, "line 96 even\nline 98 even");
        assert!(read_log(&m, "../etc/passwd", 2, None, 100).await.is_err());
    }
}
