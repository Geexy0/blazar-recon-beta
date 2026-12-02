//! Rebuild `reports/gallery.html` from sibling markdown cards.
//!
//! Does **not** convert markdown → HTML cards (that stays in Python
//! `markdown_card_to_html`). This crate only indexes existing `*.md` files
//! and links to their sibling `.html` when present.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

/// One assessment/recon card row for the gallery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GalleryEntry {
    pub title: String,
    pub host: String,
    pub mtime: SystemTime,
    pub md_name: String,
    pub html_name: Option<String>,
}

/// Parse `{phase}_{YYYYMMDD_HHMMSS}_{host}.md` into (phase, stamp, host).
pub fn parse_report_filename(name: &str) -> Option<(String, String, String)> {
    let stem = name.strip_suffix(".md")?;
    // Find stamp as `_YYYYMMDD_HHMMSS_` anywhere after a non-empty phase prefix.
    let bytes = stem.as_bytes();
    let mut i = 0usize;
    while i + 16 < bytes.len() {
        if bytes[i] == b'_'
            && bytes[i + 9] == b'_'
            && bytes[i + 16] == b'_'
            && is_digits(&bytes[i + 1..i + 9])
            && is_digits(&bytes[i + 10..i + 16])
        {
            let phase = &stem[..i];
            let stamp = &stem[i + 1..i + 16];
            let host = &stem[i + 17..];
            if !phase.is_empty() && !host.is_empty() {
                return Some((phase.to_string(), stamp.to_string(), host.to_string()));
            }
        }
        i += 1;
    }
    None
}

fn is_digits(slice: &[u8]) -> bool {
    !slice.is_empty() && slice.iter().all(|b| b.is_ascii_digit())
}

/// Read the first markdown `# ` heading, if any.
pub fn title_from_markdown(body: &str) -> Option<String> {
    for line in body.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("# ") {
            let t = rest.trim();
            if !t.is_empty() {
                return Some(t.to_string());
            }
        }
    }
    None
}

/// Collect gallery rows from every `*.md` in `dir` (non-recursive).
pub fn collect_entries(dir: &Path) -> std::io::Result<Vec<GalleryEntry>> {
    let mut entries = Vec::new();
    if !dir.is_dir() {
        return Ok(entries);
    }
    for item in fs::read_dir(dir)? {
        let item = item?;
        let path = item.path();
        if !path.is_file() {
            continue;
        }
        let name = match path.file_name().and_then(|n| n.to_str()) {
            Some(n) if n.ends_with(".md") => n.to_string(),
            _ => continue,
        };
        // Skip README-style docs that are not cards.
        if name.eq_ignore_ascii_case("readme.md") {
            continue;
        }
        let meta = item.metadata()?;
        let mtime = meta.modified().unwrap_or(SystemTime::UNIX_EPOCH);
        let body = fs::read_to_string(&path).unwrap_or_default();
        let (host_from_name, fallback_title) = match parse_report_filename(&name) {
            Some((_phase, _stamp, host)) => {
                let title = format!("{} — {}", _phase.replace('_', " "), host);
                (host, title)
            }
            None => ("unknown".to_string(), name.clone()),
        };
        let title = title_from_markdown(&body).unwrap_or(fallback_title);
        let host = if let Some((_, host_part)) = title.rsplit_once(" — ") {
            let h = host_part.trim();
            if h.is_empty() {
                host_from_name
            } else {
                h.to_string()
            }
        } else {
            host_from_name
        };
        let html_candidate = path.with_extension("html");
        let html_name = if html_candidate.is_file() {
            html_candidate
                .file_name()
                .and_then(|n| n.to_str())
                .map(|s| s.to_string())
        } else {
            None
        };
        entries.push(GalleryEntry {
            title,
            host,
            mtime,
            md_name: name,
            html_name,
        });
    }
    entries.sort_by(|a, b| b.mtime.cmp(&a.mtime).then_with(|| a.md_name.cmp(&b.md_name)));
    Ok(entries)
}

fn escape_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

fn format_mtime(t: SystemTime) -> String {
    match t.duration_since(SystemTime::UNIX_EPOCH) {
        Ok(d) => {
            let secs = d.as_secs() as i64;
            // UTC YYYY-MM-DD HH:MM:SS without external chrono dep.
            let days = secs.div_euclid(86_400);
            let tod = secs.rem_euclid(86_400) as u32;
            let (y, m, day) = civil_from_days(days);
            let hh = tod / 3600;
            let mm = (tod % 3600) / 60;
            let ss = tod % 60;
            format!("{y:04}-{m:02}-{day:02} {hh:02}:{mm:02}:{ss:02} UTC")
        }
        Err(_) => "unknown".to_string(),
    }
}

/// Howard Hinnant civil_from_days (UTC date from days since Unix epoch).
fn civil_from_days(z: i64) -> (i32, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (y as i32, m as u32, d as u32)
}

/// Render a self-contained gallery HTML document.
pub fn render_gallery_html(entries: &[GalleryEntry]) -> String {
    let mut rows = String::new();
    if entries.is_empty() {
        rows.push_str("<tr><td colspan=\"4\" class=\"empty\">No report cards yet.</td></tr>\n");
    } else {
        for e in entries {
            let link_target = e.html_name.as_deref().unwrap_or(e.md_name.as_str());
            let link_label = if e.html_name.is_some() {
                "open html"
            } else {
                "open md"
            };
            rows.push_str(&format!(
                "<tr><td class=\"title\">{title}</td><td class=\"host\">{host}</td>\
<td class=\"mtime\">{mtime}</td><td class=\"link\"><a href=\"{href}\">{label}</a> \
<span class=\"md\">(<a href=\"{md}\">md</a>)</span></td></tr>\n",
                title = escape_html(&e.title),
                host = escape_html(&e.host),
                mtime = escape_html(&format_mtime(e.mtime)),
                href = escape_html(link_target),
                label = link_label,
                md = escape_html(&e.md_name),
            ));
        }
    }
    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width, initial-scale=1"/>
<title>Blazar report gallery</title>
<style>
  :root {{
    --bg: #12141a;
    --fg: #e8e6e3;
    --muted: #9a958c;
    --line: #2a2e38;
    --accent: #7eb8ff;
  }}
  body {{
    margin: 0;
    font-family: "IBM Plex Sans", "Segoe UI", sans-serif;
    background: radial-gradient(1200px 600px at 10% -10%, #1c2433 0%, var(--bg) 55%);
    color: var(--fg);
    min-height: 100vh;
  }}
  main {{ max-width: 960px; margin: 0 auto; padding: 2.5rem 1.25rem 4rem; }}
  h1 {{ font-weight: 600; letter-spacing: 0.02em; margin: 0 0 0.35rem; }}
  p.lead {{ color: var(--muted); margin: 0 0 1.75rem; }}
  table {{ width: 100%; border-collapse: collapse; }}
  th, td {{ text-align: left; padding: 0.65rem 0.5rem; border-bottom: 1px solid var(--line); vertical-align: top; }}
  th {{ color: var(--muted); font-weight: 500; font-size: 0.85rem; text-transform: uppercase; letter-spacing: 0.04em; }}
  a {{ color: var(--accent); text-decoration: none; }}
  a:hover {{ text-decoration: underline; }}
  .md {{ color: var(--muted); font-size: 0.85rem; }}
  .empty {{ color: var(--muted); }}
  .host {{ font-family: "IBM Plex Mono", ui-monospace, monospace; font-size: 0.92rem; }}
  .mtime {{ color: var(--muted); white-space: nowrap; font-size: 0.9rem; }}
</style>
</head>
<body>
<main>
  <h1>Blazar report gallery</h1>
  <p class="lead">Auto-built by <code>blazar-watch</code> from <code>*.md</code> cards. Sibling HTML links preferred.</p>
  <table>
    <thead><tr><th>Title</th><th>Host</th><th>Modified</th><th>Link</th></tr></thead>
    <tbody>
{rows}    </tbody>
  </table>
</main>
</body>
</html>
"#
    )
}

/// Scan `dir` and write `dir/gallery.html`. Returns the output path.
pub fn rebuild_gallery(dir: &Path) -> std::io::Result<PathBuf> {
    let entries = collect_entries(dir)?;
    let html = render_gallery_html(&entries);
    let out = dir.join("gallery.html");
    fs::write(&out, html)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::tempdir;

    #[test]
    fn parse_standard_report_name() {
        let (phase, stamp, host) =
            parse_report_filename("assessment_20261002_110200_lab.example.md").unwrap();
        assert_eq!(phase, "assessment");
        assert_eq!(stamp, "20261002_110200");
        assert_eq!(host, "lab.example");
    }

    #[test]
    fn parse_recon_with_underscored_phase() {
        let (phase, stamp, host) =
            parse_report_filename("recon_deep_20261003_091500_lab.example.md").unwrap();
        assert_eq!(phase, "recon_deep");
        assert_eq!(stamp, "20261003_091500");
        assert_eq!(host, "lab.example");
    }

    #[test]
    fn gallery_builder_from_fixture_dir() {
        let tmp = tempdir().unwrap();
        let dir = tmp.path();

        let md1 = dir.join("assessment_20261002_110200_lab.example.md");
        let mut f = fs::File::create(&md1).unwrap();
        writeln!(
            f,
            "# Assessment — lab.example\n\n_Exported by Blazar._\n"
        )
        .unwrap();
        drop(f);
        fs::write(
            dir.join("assessment_20261002_110200_lab.example.html"),
            "<html><body>card</body></html>",
        )
        .unwrap();

        let md2 = dir.join("recon_20261001_090000_lab.example.md");
        fs::write(
            &md2,
            "# Recon — lab.example\n\nports open\n",
        )
        .unwrap();
        // no sibling html for md2

        let out = rebuild_gallery(dir).unwrap();
        assert_eq!(out, dir.join("gallery.html"));
        let body = fs::read_to_string(&out).unwrap();
        assert!(body.contains("Blazar report gallery"));
        assert!(body.contains("Assessment — lab.example"));
        assert!(body.contains("lab.example"));
        assert!(body.contains("assessment_20261002_110200_lab.example.html"));
        assert!(body.contains("Recon — lab.example"));
        assert!(body.contains("lab.example"));
        // md-only card still listed, links to .md
        assert!(body.contains("recon_20261001_090000_lab.example.md"));
        assert!(!body.contains("No report cards yet."));
    }

    #[test]
    fn empty_dir_gallery() {
        let tmp = tempdir().unwrap();
        let body = render_gallery_html(&collect_entries(tmp.path()).unwrap());
        assert!(body.contains("No report cards yet."));
    }
}
