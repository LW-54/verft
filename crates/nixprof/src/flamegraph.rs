//! Folded stack normalization, native SVG flamegraph rendering (`inferno`), and Speedscope export.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::BufWriter;
use std::path::Path;

use inferno::flamegraph::{self, Options};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::shim::NixInvocationRecord;
use crate::util::{round2, u64_to_f64};

/// Per-frame sample count and percentage.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FrameStat {
    /// Normalized stack frame label.
    pub frame: String,
    /// Sample count.
    pub samples: u64,
    /// Percentage of total samples.
    pub pct: f64,
}

/// Per-area (module/subsystem) sample breakdown.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AreaStat {
    /// Subsystem classification label.
    pub area: String,
    /// Direct leaf samples in this area.
    pub self_samples: u64,
    /// Direct leaf sample percentage.
    pub self_pct: f64,
    /// Inclusive samples passing through this area.
    pub incl_samples: u64,
    /// Inclusive sample percentage.
    pub incl_pct: f64,
}

/// Aggregated summary of folded Nix evaluation stack samples.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ProfileSummary {
    /// Total merged samples across all invocations.
    pub total_samples: u64,
    /// Top self-time frames.
    pub top_self: Vec<FrameStat>,
    /// Top inclusive-time frames.
    pub top_inclusive: Vec<FrameStat>,
    /// Breakdown by subsystem area.
    pub by_area: Vec<AreaStat>,
}

/// Normalizes store paths and flake guillemet URIs in a folded Nix profiler stack frame.
#[must_use]
pub fn strip_store_prefix(s: &str, repo_root: &str) -> String {
    let mut out = s.trim().to_string();
    if !repo_root.is_empty() {
        let prefix = format!("{}/", repo_root.trim_end_matches('/'));
        out = out.replace(&prefix, "repo/");
    }

    // Normalize Nix flake URI guillemets: «github:owner/repo/rev?narHash=...»/ -> input:repo/
    while let (Some(start), Some(end_rel)) = (out.find('«'), out.find('»')) {
        if end_rel <= start {
            break;
        }
        let inner_start = start.saturating_add('«'.len_utf8());
        let Some(inner) = out.get(inner_start..end_rel) else {
            break;
        };
        let replacement = if inner.starts_with("git+file://") || inner.starts_with("path:") {
            "repo".to_string()
        } else if let Some(rest) = inner.strip_prefix("github:") {
            let mut parts = rest.split('/');
            let _owner = parts.next();
            let repo = parts
                .next()
                .unwrap_or("github")
                .split('?')
                .next()
                .unwrap_or("github");
            format!("input:{repo}")
        } else if inner == "none" {
            "<none>".to_string()
        } else {
            let short = inner.split('?').next().unwrap_or(inner);
            format!("input:{short}")
        };
        let end = end_rel.saturating_add('»'.len_utf8());
        out.replace_range(start..end, &replacement);
    }

    // Normalize /nix/store/<32-char-hash>-<name>/
    let mut result = String::with_capacity(out.len());
    let mut rest = out.as_str();
    while !rest.is_empty() {
        if let Some(after_prefix) = rest.strip_prefix("/nix/store/")
            && after_prefix.len() > 33
            && after_prefix.as_bytes().get(32) == Some(&b'-')
            && let Some(after_dash) = after_prefix.get(33..)
            && let Some((pkg, remainder)) = after_dash.split_once('/')
        {
            if pkg == "source" {
                result.push_str("repo/");
            } else {
                result.push_str("store:");
                result.push_str(pkg);
                result.push('/');
            }
            rest = remainder;
            continue;
        }
        let Some(ch) = rest.chars().next() else {
            break;
        };
        result.push(ch);
        rest = rest.get(ch.len_utf8()..).unwrap_or("");
    }
    result
}

/// Classifies a normalized stack frame into a high-level subsystem area.
#[must_use]
pub fn classify_area(norm: &str) -> String {
    if let Some((_, rel)) = norm.split_once("repo/") {
        let mut parts = rel.split('/');
        let p0 = parts.next().unwrap_or("root");
        if let Some(p1) = parts.next()
            && !p1.contains(':')
        {
            return format!("repo/{p0}/{p1}");
        }
        return format!("repo/{p0}");
    }
    if norm.starts_with("primop ") || norm.contains("primop") {
        return "nix-primops".to_string();
    }
    if norm.contains("lib/modules.nix")
        || norm.contains("lib/types.nix")
        || norm.contains("lib/options.nix")
    {
        return "nixpkgs/module-system".to_string();
    }
    if norm.contains("nixos/modules/") {
        return "nixpkgs/nixos-modules".to_string();
    }
    if norm.contains("/lib/") {
        return "nixpkgs/lib".to_string();
    }
    if norm.contains("pkgs/") {
        return "nixpkgs/pkgs".to_string();
    }
    "other".to_string()
}

/// Normalizes and merges one or more folded stack files into deterministic lines + summary.
#[must_use]
pub fn merge_and_analyze_folded(files: &[&Path], repo_root: &str) -> (Vec<String>, ProfileSummary) {
    let mut merged: BTreeMap<String, u64> = BTreeMap::new();
    let mut self_counts: BTreeMap<String, u64> = BTreeMap::new();
    let mut incl_counts: BTreeMap<String, u64> = BTreeMap::new();
    let mut area_self: BTreeMap<String, u64> = BTreeMap::new();
    let mut area_incl: BTreeMap<String, u64> = BTreeMap::new();
    let mut total_samples: u64 = 0;

    for f in files {
        let Ok(content) = fs::read_to_string(f) else {
            continue;
        };
        for line in content.lines() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            let Some((stack_raw, count_raw)) = line.rsplit_once(' ') else {
                continue;
            };
            let Ok(count) = count_raw.parse::<u64>() else {
                continue;
            };
            let frames: Vec<String> = stack_raw
                .split(';')
                .map(|fr| strip_store_prefix(fr, repo_root))
                .filter(|fr| !fr.is_empty())
                .collect();
            let Some(leaf) = frames.last() else {
                continue;
            };
            total_samples = total_samples.saturating_add(count);

            let norm_stack = frames.join(";");
            let m_entry = merged.entry(norm_stack).or_insert(0);
            *m_entry = m_entry.saturating_add(count);

            let s_entry = self_counts.entry(leaf.clone()).or_insert(0);
            *s_entry = s_entry.saturating_add(count);
            let as_entry = area_self.entry(classify_area(leaf)).or_insert(0);
            *as_entry = as_entry.saturating_add(count);

            let unique_frames: BTreeSet<&String> = frames.iter().collect();
            for fr in unique_frames {
                let ie = incl_counts.entry(fr.clone()).or_insert(0);
                *ie = ie.saturating_add(count);
            }
            let unique_areas: BTreeSet<String> =
                frames.iter().map(|fr| classify_area(fr)).collect();
            for area in unique_areas {
                let ai = area_incl.entry(area).or_insert(0);
                *ai = ai.saturating_add(count);
            }
        }
    }

    let folded_lines: Vec<String> = merged
        .into_iter()
        .map(|(stack, cnt)| format!("{stack} {cnt}"))
        .collect();

    let pct = |samples: u64| -> f64 {
        if total_samples > 0 {
            round2(u64_to_f64(samples) / u64_to_f64(total_samples) * 100.0)
        } else {
            0.0
        }
    };

    let to_top = |map: BTreeMap<String, u64>, limit: usize| -> Vec<FrameStat> {
        let mut items: Vec<(String, u64)> = map.into_iter().collect();
        items.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        items
            .into_iter()
            .take(limit)
            .map(|(frame, samples)| FrameStat {
                frame,
                samples,
                pct: pct(samples),
            })
            .collect()
    };

    let mut areas: Vec<AreaStat> = area_self
        .into_iter()
        .map(|(area, self_samples)| {
            let incl_samples = area_incl.get(&area).copied().unwrap_or(self_samples);
            AreaStat {
                area,
                self_samples,
                self_pct: pct(self_samples),
                incl_samples,
                incl_pct: pct(incl_samples),
            }
        })
        .collect();
    areas.sort_by(|a, b| {
        b.self_samples
            .cmp(&a.self_samples)
            .then_with(|| a.area.cmp(&b.area))
    });

    let summary = ProfileSummary {
        total_samples,
        top_self: to_top(self_counts, 15),
        top_inclusive: to_top(incl_counts, 15),
        by_area: areas,
    };

    (folded_lines, summary)
}

/// Renders an interactive SVG flamegraph natively via embedded `inferno`.
///
/// # Errors
///
/// Returns an error string on file creation or rendering failure.
pub fn write_svg_flamegraph(
    folded_lines: &[String],
    title: &str,
    out_svg: &Path,
) -> Result<(), String> {
    if folded_lines.is_empty() {
        return Ok(());
    }
    let mut opts = Options::default();
    opts.title = title.to_string();
    opts.count_name = "samples".to_string();
    opts.min_width = 0.2;

    let file = File::create(out_svg).map_err(|e| format!("create svg: {e}"))?;
    let writer = BufWriter::new(file);
    flamegraph::from_lines(&mut opts, folded_lines.iter().map(String::as_str), writer)
        .map_err(|e| format!("inferno flamegraph render failed: {e}"))
}

/// Emits a multi-profile Speedscope JSON containing a chronological Gantt timeline
/// and a merged Nix eval sampled flamegraph.
///
/// # Errors
///
/// Returns an error string on serialization or file write failure.
#[allow(clippy::too_many_lines)]
pub fn write_speedscope_json(
    trace_name: &str,
    total_wall_ms: f64,
    invocations: &[NixInvocationRecord],
    folded_lines: &[String],
    freq_hz: u32,
    out_path: &Path,
) -> Result<(), String> {
    let mut frame_index: BTreeMap<String, usize> = BTreeMap::new();
    let mut frames: Vec<serde_json::Value> = Vec::new();

    let mut intern_frame = |name: &str| -> usize {
        if let Some(&idx) = frame_index.get(name) {
            return idx;
        }
        let idx = frames.len();
        frames.push(json!({ "name": name }));
        frame_index.insert(name.to_string(), idx);
        idx
    };

    let mut events: Vec<(f64, u8, usize)> = Vec::new();
    let root_frame = intern_frame(&format!("trace: {trace_name}"));
    events.push((0.0, 0, root_frame));

    let mut sorted_inv: Vec<&NixInvocationRecord> = invocations.iter().collect();
    sorted_inv.sort_by(|a, b| a.start_ms.total_cmp(&b.start_ms));

    for inv in &sorted_inv {
        let label = format!(
            "nix #{} {} ({:.2}s)",
            inv.id,
            inv.args
                .iter()
                .take(4)
                .cloned()
                .collect::<Vec<_>>()
                .join(" "),
            inv.wall_s
        );
        let f_inv = intern_frame(&label);
        let s = inv.start_ms.max(0.0);
        let e = inv.end_ms.max(s + 0.1);
        events.push((s, 0, f_inv));

        let mut acts: Vec<_> = inv
            .activities
            .iter()
            .filter(|a| {
                a.duration_ms >= 5.0
                    && matches!(
                        a.kind.as_str(),
                        "build"
                            | "substitute"
                            | "copyPath"
                            | "fetchTree"
                            | "fileTransfer"
                            | "realise"
                    )
            })
            .collect();
        acts.sort_by(|a, b| a.start_ms.total_cmp(&b.start_ms));

        let mut cursor = s;
        for act in acts {
            let a_start = act.start_ms.max(cursor).min(e);
            let a_end = act.end_ms.max(a_start).min(e);
            if a_end <= a_start {
                continue;
            }
            let act_label = act.drv.as_ref().map_or_else(
                || format!("{}: {}", act.kind, act.text),
                |drv| format!("{}: {drv}", act.kind),
            );
            let f_act = intern_frame(&act_label);
            events.push((a_start, 0, f_act));
            events.push((a_end, 1, f_act));
            cursor = a_end;
        }

        events.push((e, 1, f_inv));
    }

    events.push((total_wall_ms.max(1.0), 1, root_frame));

    let speedscope_events: Vec<serde_json::Value> = events
        .into_iter()
        .map(|(at, k, frame)| {
            json!({
                "type": if k == 0 { "O" } else { "C" },
                "at": round2(at),
                "frame": frame,
            })
        })
        .collect();

    let mut profiles: Vec<serde_json::Value> = vec![json!({
        "type": "evented",
        "name": format!("Timeline ({trace_name})"),
        "unit": "milliseconds",
        "startValue": 0.0,
        "endValue": total_wall_ms.max(1.0),
        "events": speedscope_events,
    })];

    if !folded_lines.is_empty() {
        let ms_per_sample = 1000.0 / f64::from(freq_hz.max(1));
        let mut samples: Vec<Vec<usize>> = Vec::with_capacity(folded_lines.len());
        let mut weights: Vec<f64> = Vec::with_capacity(folded_lines.len());
        let mut total_w = 0.0;

        for line in folded_lines {
            if let Some((stack_str, cnt_str)) = line.rsplit_once(' ')
                && let Ok(cnt) = cnt_str.parse::<u64>()
            {
                let stack: Vec<usize> = stack_str
                    .split(';')
                    .filter(|s| !s.is_empty())
                    .map(&mut intern_frame)
                    .collect();
                if !stack.is_empty() {
                    let w = u64_to_f64(cnt) * ms_per_sample;
                    total_w += w;
                    samples.push(stack);
                    weights.push(round2(w));
                }
            }
        }

        profiles.push(json!({
            "type": "sampled",
            "name": "Nix Eval Flamegraph (merged)",
            "unit": "milliseconds",
            "startValue": 0.0,
            "endValue": round2(total_w),
            "samples": samples,
            "weights": weights,
        }));
    }

    let doc = json!({
        "$schema": "https://www.speedscope.app/file-format-schema.json",
        "version": "0.0.1",
        "name": format!("nixprof: {trace_name}"),
        "exporter": "nixprof 0.1.0",
        "shared": { "frames": frames },
        "profiles": profiles,
    });

    let serialized =
        serde_json::to_string(&doc).map_err(|e| format!("serialize speedscope: {e}"))?;
    fs::write(out_path, serialized).map_err(|e| format!("write speedscope: {e}"))
}
