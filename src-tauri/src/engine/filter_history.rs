//! Rule subscription update diffs and a small persisted history ring.
//!
//! Every successful subscription download is compared against the previous
//! filter file so the UI can explain what actually changed. Failed downloads
//! are recorded too, with their error message.

use crate::config::models::FilterSubscription;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::Path;

const HISTORY_FILE: &str = "filter_update_history.json";
const HISTORY_LIMIT: usize = 30;
const SAMPLE_LIMIT: usize = 10;
const SAMPLE_CHARS: usize = 180;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct FilterUpdateDiff {
    pub subscription_id: String,
    pub name: String,
    pub updated_at: String,
    pub ok: bool,
    pub error: Option<String>,
    pub before_rules: usize,
    pub after_rules: usize,
    pub added_rules: usize,
    pub removed_rules: usize,
    pub added_samples: Vec<String>,
    pub removed_samples: Vec<String>,
}

fn truncated(line: &str) -> String {
    let mut out: String = line.chars().take(SAMPLE_CHARS).collect();
    if line.chars().count() > SAMPLE_CHARS {
        out.push('…');
    }
    out
}

fn comparable_lines(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('!') && !l.starts_with('['))
        .map(str::to_string)
        .collect()
}

fn multiset_add(map: &mut HashMap<String, usize>, key: &str) {
    *map.entry(key.to_string()).or_insert(0) += 1;
}

/// Compare two filter files line-by-line as multisets. Returns added/removed
/// counts plus up to ten samples from each side that actually differ.
pub fn compute_filter_diff(
    subscription: &FilterSubscription,
    old_text: &str,
    new_text: &str,
    ok: bool,
    error: Option<String>,
    updated_at: String,
) -> FilterUpdateDiff {
    let old_lines = comparable_lines(old_text);
    let new_lines = comparable_lines(new_text);
    let mut old_counts: HashMap<String, usize> = HashMap::new();
    for line in &old_lines {
        multiset_add(&mut old_counts, line);
    }
    let mut new_counts: HashMap<String, usize> = HashMap::new();
    for line in &new_lines {
        multiset_add(&mut new_counts, line);
    }

    let mut added_rules = 0usize;
    let mut removed_rules = 0usize;
    let mut added_samples = Vec::new();
    let mut removed_samples = Vec::new();
    let mut seen_added = std::collections::HashSet::new();
    for line in &new_lines {
        let old_n = old_counts.get(line).copied().unwrap_or(0);
        let new_n = new_counts.get(line).copied().unwrap_or(0);
        let delta = new_n.saturating_sub(old_n);
        if delta > 0 && seen_added.insert(line.clone()) {
            added_rules += delta;
            if added_samples.len() < SAMPLE_LIMIT {
                added_samples.push(truncated(line));
            }
        }
    }
    let mut seen_removed = std::collections::HashSet::new();
    for line in &old_lines {
        let old_n = old_counts.get(line).copied().unwrap_or(0);
        let new_n = new_counts.get(line).copied().unwrap_or(0);
        let delta = old_n.saturating_sub(new_n);
        if delta > 0 && seen_removed.insert(line.clone()) {
            removed_rules += delta;
            if removed_samples.len() < SAMPLE_LIMIT {
                removed_samples.push(truncated(line));
            }
        }
    }

    FilterUpdateDiff {
        subscription_id: subscription.id.clone(),
        name: subscription.name.clone(),
        updated_at,
        ok,
        error,
        before_rules: old_lines.len(),
        after_rules: new_lines.len(),
        added_rules,
        removed_rules,
        added_samples,
        removed_samples,
    }
}

pub fn load_history(data_dir: &Path) -> Vec<FilterUpdateDiff> {
    let raw = match fs::read_to_string(data_dir.join(HISTORY_FILE)) {
        Ok(raw) => raw,
        Err(_) => return Vec::new(),
    };
    let mut history: Vec<FilterUpdateDiff> = serde_json::from_str(&raw).unwrap_or_default();
    history.truncate(HISTORY_LIMIT);
    history
}

pub fn append_history(data_dir: &Path, diff: FilterUpdateDiff) {
    let mut history = load_history(data_dir);
    // Avoid duplicate failure entries for the exact same update attempt.
    history.insert(0, diff);
    history.truncate(HISTORY_LIMIT);
    if let Ok(json) = serde_json::to_string_pretty(&history) {
        if let Err(err) =
            crate::engine::filter_updater::write_file_atomically(&data_dir.join(HISTORY_FILE), &json)
        {
            tracing::warn!("保存订阅更新历史失败: {err}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sub() -> FilterSubscription {
        FilterSubscription {
            id: "ext-1".into(),
            name: "Test List".into(),
            description: String::new(),
            category: crate::config::models::FilterCategory::Ads,
            url: "https://example.invalid/list.txt".into(),
            enabled: true,
            builtin: false,
            rule_count: 0,
            last_updated: None,
            last_error: None,
        }
    }

    #[test]
    fn diff_counts_added_removed_and_ignores_comments() {
        let old = "! comment\n||old.example^\n||kept.example^\n";
        let new = "! changed comment\n||kept.example^\n||new.example^\n||new.example^\n";
        let diff = compute_filter_diff(&sub(), old, new, true, None, "2027-01-02T00:00:00Z".into());
        assert_eq!(diff.before_rules, 2);
        assert_eq!(diff.after_rules, 3);
        assert_eq!(diff.added_rules, 2);
        assert_eq!(diff.removed_rules, 1);
        assert_eq!(diff.added_samples, vec!["||new.example^"]);
        assert_eq!(diff.removed_samples, vec!["||old.example^"]);
    }

    #[test]
    fn diff_records_failed_updates() {
        let diff = compute_filter_diff(
            &sub(),
            "||old.example^",
            "||old.example^",
            false,
            Some("timeout".into()),
            "2027-01-02T00:00:00Z".into(),
        );
        assert!(!diff.ok);
        assert_eq!(diff.error.as_deref(), Some("timeout"));
    }
}
