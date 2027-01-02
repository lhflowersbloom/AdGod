use crate::config::models::{AppSettings, FilterCategory};
use crate::engine::filter_history::{load_history, FilterUpdateDiff};
use adblock::engine::Engine;
use adblock::lists::{FilterSet, ParseOptions};
use adblock::request::Request as AdblockRequest;
use arc_swap::ArcSwap;
use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::sync::Arc;

pub const STARTER_FILTERS: &str = include_str!("../../assets/starter_filters.txt");

// Compile-time guarantee that adblock::Engine is Send + Sync (single-thread feature disabled).
const _: fn() = || {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<Engine>();
};

#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AdblockRuleStats {
    pub total_lines: usize,
    pub network_rules: usize,
    pub cosmetic_rules: usize,
    pub skipped_rules: usize,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleSourceExplain {
    pub name: String,
    pub is_privacy: bool,
    pub network_rules: usize,
    pub cosmetic_rules: usize,
    pub invalid_rules: usize,
    pub invalid_samples: Vec<String>,
}

#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleExplainReport {
    pub stats: AdblockRuleStats,
    pub sources: Vec<RuleSourceExplain>,
    pub skipped_rules: usize,
    #[serde(default)]
    pub history: Vec<FilterUpdateDiff>,
}

const INVALID_SAMPLE_LIMIT: usize = 20;
const INVALID_SAMPLE_CHARS: usize = 180;

fn truncate_invalid_sample(line: &str) -> String {
    let trimmed = line.trim();
    let mut out: String = trimmed.chars().take(INVALID_SAMPLE_CHARS).collect();
    if trimmed.chars().count() > INVALID_SAMPLE_CHARS {
        out.push('…');
    }
    out
}

#[derive(Debug, Clone)]
pub struct AdblockDecision {
    pub blocked: bool,
    pub is_tracker: bool,
    pub rule: Option<String>,
    pub filter_list: Option<String>,
    pub exception: Option<String>,
    pub redirect: Option<String>,
    pub rewritten_url: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct PageCosmetics {
    pub css_selectors: Vec<String>,
    pub dom_shield_selectors: Vec<String>,
    pub injected_script: String,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct SnapshotMeta {
    version: String,
    fingerprint: String,
    rule_count: usize,
    #[serde(default)]
    rule_stats: AdblockRuleStats,
    source_meta: HashMap<usize, (String, bool)>,
    #[serde(default)]
    rule_sources: Vec<RuleSourceExplain>,
    domain_cosmetics: Vec<(Vec<String>, String, bool)>,
}

const SNAPSHOT_VERSION: &str = "v4";
const SNAPSHOT_FILE_NAME: &str = ".engine_snapshot.bin";

fn fnv1a_update(h1: &mut u64, h2: &mut u64, bytes: &[u8]) {
    for (i, &b) in bytes.iter().enumerate() {
        *h1 ^= b as u64;
        *h1 = h1.wrapping_mul(0x100000001b3);
        *h2 ^= (b as u64).wrapping_add(i as u64);
        *h2 = h2.wrapping_mul(0x100000001b3);
    }
    *h1 ^= 0xff;
    *h1 = h1.wrapping_mul(0x100000001b3);
    *h2 ^= 0xfe;
    *h2 = h2.wrapping_mul(0x100000001b3);
}

// Only retain one subscription at a time. On a cache miss, fingerprint the
// actual compile inputs again in case an update replaced a file during lookup.
fn visit_snapshot_inputs(
    settings: &AppSettings,
    data_dir: &Path,
    include_external: bool,
    mut visit: impl FnMut(&crate::config::models::FilterSubscription, String),
) -> String {
    let mut h1: u64 = 0xcbf29ce484222325;
    let mut h2: u64 = 0x84222325cbf29ce4;
    fnv1a_update(&mut h1, &mut h2, SNAPSHOT_VERSION.as_bytes());
    fnv1a_update(&mut h1, &mut h2, env!("CARGO_PKG_VERSION").as_bytes());
    fnv1a_update(
        &mut h1,
        &mut h2,
        if settings.ad_blocker.low_memory_mode { b"1" } else { b"0" },
    );
    for sub in &settings.ad_blocker.subscriptions {
        if !sub.enabled {
            continue;
        }
        fnv1a_update(&mut h1, &mut h2, b"sub");
        fnv1a_update(&mut h1, &mut h2, sub.id.as_bytes());
        fnv1a_update(&mut h1, &mut h2, sub.name.as_bytes());
        fnv1a_update(&mut h1, &mut h2, sub.url.as_bytes());
        let cat = format!("{:?}", sub.category);
        fnv1a_update(&mut h1, &mut h2, cat.as_bytes());
        if sub.builtin || sub.url.starts_with("builtin://") {
            fnv1a_update(&mut h1, &mut h2, b"builtin");
            fnv1a_update(&mut h1, &mut h2, STARTER_FILTERS.as_bytes());
            visit(sub, STARTER_FILTERS.to_owned());
        } else if include_external {
            let file_path = data_dir.join("filters").join(format!("{}.txt", sub.id));
            if let Ok(text) = fs::read_to_string(&file_path) {
                fnv1a_update(&mut h1, &mut h2, b"external");
                fnv1a_update(&mut h1, &mut h2, text.as_bytes());
                visit(sub, text);
            } else {
                fnv1a_update(&mut h1, &mut h2, b"missing");
            }
        }
    }
    for u in &settings.ad_blocker.user_rules {
        if !u.enabled {
            continue;
        }
        let trimmed = u.rule.trim();
        if trimmed.is_empty() || trimmed.starts_with('!') {
            continue;
        }
        fnv1a_update(&mut h1, &mut h2, b"usr");
        fnv1a_update(&mut h1, &mut h2, trimmed.as_bytes());
    }
    format!("{h1:016x}{h2:016x}")
}

fn snapshot_fingerprint(settings: &AppSettings, data_dir: &Path) -> String {
    visit_snapshot_inputs(settings, data_dir, true, |_, _| {})
}

fn try_load_snapshot(data_dir: &Path, fingerprint: &str) -> Option<CompiledAdblock> {
    let path = data_dir.join("filters").join(SNAPSHOT_FILE_NAME);
    let data = fs::read(&path).ok()?;
    if data.len() < 4 {
        return None;
    }
    let meta_len = u32::from_be_bytes([data[0], data[1], data[2], data[3]]) as usize;
    let body_start = 4usize.checked_add(meta_len)?;
    if data.len() < body_start {
        return None;
    }
    let meta: SnapshotMeta = serde_json::from_slice(&data[4..body_start]).ok()?;
    if meta.version != SNAPSHOT_VERSION || meta.fingerprint != fingerprint {
        return None;
    }
    let mut engine = Engine::default();
    engine.deserialize(&data[body_start..]).ok()?;
    engine.use_resources(crate::engine::scriptlets::builtin_scriptlet_resources());
    Some(CompiledAdblock {
        engine,
        rule_count: meta.rule_count,
        rule_stats: meta.rule_stats,
        source_meta: meta.source_meta,
        rule_sources: meta.rule_sources,
        domain_cosmetics: meta.domain_cosmetics,
    })
}

fn replace_binary_file(temp: &Path, target: &Path) -> std::io::Result<()> {
    #[cfg(windows)]
    if target.exists() {
        use std::os::windows::ffi::OsStrExt;
        use windows::core::PCWSTR;
        use windows::Win32::Storage::FileSystem::{ReplaceFileW, REPLACE_FILE_FLAGS};
        let target_w: Vec<u16> = target.as_os_str().encode_wide().chain(Some(0)).collect();
        let temp_w: Vec<u16> = temp.as_os_str().encode_wide().chain(Some(0)).collect();
        unsafe {
            ReplaceFileW(
                PCWSTR(target_w.as_ptr()),
                PCWSTR(temp_w.as_ptr()),
                PCWSTR::null(),
                REPLACE_FILE_FLAGS(0),
                None,
                None,
            )
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        }
        return Ok(());
    }
    fs::rename(temp, target)
}

fn save_snapshot(data_dir: &Path, fingerprint: &str, compiled: &CompiledAdblock) {
    let meta = SnapshotMeta {
        version: SNAPSHOT_VERSION.to_string(),
        fingerprint: fingerprint.to_string(),
        rule_count: compiled.rule_count,
        rule_stats: compiled.rule_stats.clone(),
        source_meta: compiled.source_meta.clone(),
        rule_sources: compiled.rule_sources.clone(),
        domain_cosmetics: compiled.domain_cosmetics.clone(),
    };
    let Ok(meta_bytes) = serde_json::to_vec(&meta) else {
        return;
    };
    let Ok(meta_len) = u32::try_from(meta_bytes.len()) else {
        return;
    };
    let engine_bytes = compiled.engine.serialize();
    let mut payload = Vec::with_capacity(4 + meta_bytes.len() + engine_bytes.len());
    payload.extend_from_slice(&meta_len.to_be_bytes());
    payload.extend_from_slice(&meta_bytes);
    payload.extend_from_slice(&engine_bytes);

    let dir = data_dir.join("filters");
    if let Err(err) = fs::create_dir_all(&dir) {
        tracing::debug!("Failed to create snapshot dir: {err}");
        return;
    }
    let target = dir.join(SNAPSHOT_FILE_NAME);
    let temp = dir.join(format!(".engine_snapshot.{}.tmp", uuid::Uuid::new_v4()));
    if let Err(err) = fs::write(&temp, &payload) {
        tracing::debug!("Failed to write engine snapshot temp file: {err}");
        return;
    }
    if let Err(err) = replace_binary_file(&temp, &target) {
        let _ = fs::remove_file(&temp);
        tracing::debug!("Failed to replace engine snapshot: {err}");
    }
}

struct CompiledAdblock {
    engine: Engine,
    rule_count: usize,
    rule_stats: AdblockRuleStats,
    source_meta: HashMap<usize, (String, bool)>, // source_index -> (filter_list_name, is_privacy)
    rule_sources: Vec<RuleSourceExplain>,
    domain_cosmetics: Vec<(Vec<String>, String, bool)>, // (domains, selector, is_exception)
}

#[derive(Clone)]
pub struct AdblockManager {
    inner: Arc<ArcSwap<CompiledAdblock>>,
    allowlist: Arc<ArcSwap<AllowlistState>>,
}

struct AllowlistState { entries: Vec<String>, inverted: bool }

impl AllowlistState {
    fn from_settings(settings: &AppSettings) -> Self {
        Self {
            entries: settings.ad_blocker.allowlist.iter().map(|d| d.trim().trim_start_matches("*.").to_ascii_lowercase()).filter(|d| !d.is_empty()).collect(),
            inverted: settings.ad_blocker.allowlist_inverted,
        }
    }
}

impl AdblockManager {
    pub fn new(settings: &AppSettings, data_dir: &Path) -> Self {
        let compiled = Self::compile(settings, data_dir, true);
        let allowlist = AllowlistState::from_settings(settings);
        Self {
            inner: Arc::new(ArcSwap::from_pointee(compiled)),
            allowlist: Arc::new(ArcSwap::from_pointee(allowlist)),
        }
    }

    pub fn new_fast(settings: &AppSettings) -> Self {
        let dummy = Path::new(".");
        let compiled = Self::compile(settings, dummy, false);
        let allowlist = AllowlistState::from_settings(settings);
        Self {
            inner: Arc::new(ArcSwap::from_pointee(compiled)),
            allowlist: Arc::new(ArcSwap::from_pointee(allowlist)),
        }
    }

    pub fn update_allowlist(&self, settings: &AppSettings) {
        self.allowlist.store(Arc::new(AllowlistState::from_settings(settings)));
    }

    pub fn has_downloaded_external_filters(settings: &AppSettings, data_dir: &Path) -> bool {
        settings.ad_blocker.subscriptions.iter().any(|sub| {
            sub.enabled
                && !sub.builtin
                && !sub.url.starts_with("builtin://")
                && data_dir
                    .join("filters")
                    .join(format!("{}.txt", sub.id))
                    .exists()
        })
    }

    pub fn reload(&self, settings: &AppSettings, data_dir: &Path) -> usize {
        self.update_allowlist(settings);
        let compiled = Self::compile(settings, data_dir, true);
        let count = compiled.rule_count;
        self.inner.store(Arc::new(compiled));
        count
    }

    pub fn total_rules(&self) -> usize {
        self.inner.load().rule_count
    }

    pub fn rule_stats(&self) -> AdblockRuleStats {
        self.inner.load().rule_stats.clone()
    }

    /// Human-readable explanation of the currently loaded rules: per-source
    /// accepted counts, rejected/unsupported rule samples, and (when loaded by
    /// the command layer) recent subscription update diffs.
    pub fn rule_explain(&self, data_dir: &Path) -> RuleExplainReport {
        let state = self.inner.load();
        RuleExplainReport {
            stats: state.rule_stats.clone(),
            sources: state.rule_sources.clone(),
            skipped_rules: state.rule_stats.skipped_rules,
            history: load_history(data_dir),
        }
    }

    pub(crate) fn publish_prepared(&self, prepared: Self) {
        self.inner.store(prepared.inner.load_full());
        self.allowlist.store(prepared.allowlist.load_full());
    }

    pub fn count_rules(text: &str) -> usize {
        text.lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('!') && !l.starts_with('['))
            .count()
    }

    fn compile(settings: &AppSettings, data_dir: &Path, include_external: bool) -> CompiledAdblock {
        if include_external && data_dir.join("filters").join(SNAPSHOT_FILE_NAME).is_file() {
            let fp = snapshot_fingerprint(settings, data_dir);
            if let Some(cached) = try_load_snapshot(data_dir, &fp) {
                tracing::info!("Loaded adblock engine from snapshot ({} rules)", cached.rule_count);
                return cached;
            }
        }

        let mut filter_set = FilterSet::new(!settings.ad_blocker.low_memory_mode);
        let mut source_meta: HashMap<usize, (String, bool)> = HashMap::new();
        let mut domain_cosmetics: Vec<(Vec<String>, String, bool)> = Vec::new();
        let mut total_rules = 0usize;
        let opts = ParseOptions::default();

        let fp = visit_snapshot_inputs(settings, data_dir, include_external, |sub, text| {
            if sub.builtin || sub.url.starts_with("builtin://") {
                collect_domain_cosmetics(&text, &mut domain_cosmetics);
            }
            total_rules += Self::count_rules(&text);
            let is_privacy = sub.category == FilterCategory::Privacy;
            let rec = filter_set.add_filter_list(text, opts);
            source_meta.insert(rec.source_index, (sub.name.clone(), is_privacy));
        });

        // User rules take highest priority semantics via Adblock Engine exception handling
        let user_text = settings
            .ad_blocker
            .user_rules
            .iter()
            .filter(|u| u.enabled)
            .map(|u| u.rule.trim())
            .filter(|l| !l.is_empty() && !l.starts_with('!'))
            .collect::<Vec<_>>()
            .join("\n");
        if !user_text.is_empty() {
            collect_domain_cosmetics(&user_text, &mut domain_cosmetics);
            total_rules += Self::count_rules(&user_text);
            let rec = filter_set.add_filter_list(user_text, opts);
            source_meta.insert(rec.source_index, ("用户规则".to_string(), false));
        }

        let mut engine = Engine::new_with_filter_set(filter_set);
        engine.use_resources(crate::engine::scriptlets::builtin_scriptlet_resources());
        let debug_info = engine.get_debug_info();
        let network_rules: usize = debug_info
            .source_info
            .iter()
            .map(|s| s.network_filter_count as usize)
            .sum();
        let cosmetic_rules: usize = debug_info
            .source_info
            .iter()
            .map(|s| s.cosmetic_filter_count as usize)
            .sum();
        let accepted = network_rules.saturating_add(cosmetic_rules);
        let rule_stats = AdblockRuleStats {
            total_lines: total_rules,
            network_rules,
            cosmetic_rules,
            skipped_rules: total_rules.saturating_sub(accepted),
        };
        let rule_sources: Vec<RuleSourceExplain> = debug_info
            .source_info
            .iter()
            .enumerate()
            .map(|(idx, info)| {
                let (name, is_privacy) = source_meta
                    .get(&idx)
                    .cloned()
                    .unwrap_or_else(|| (format!("规则源 #{}", idx + 1), false));
                let invalid_lines = info.invalid_lines.len();
                let invalid_samples: Vec<String> = info
                    .invalid_lines
                    .iter()
                    .take(INVALID_SAMPLE_LIMIT)
                    .map(|l| truncate_invalid_sample(l))
                    .collect();
                RuleSourceExplain {
                    name,
                    is_privacy,
                    network_rules: info.network_filter_count as usize,
                    cosmetic_rules: info.cosmetic_filter_count as usize,
                    invalid_rules: (info.parse_error as usize).max(invalid_lines),
                    invalid_samples,
                }
            })
            .collect();
        let compiled = CompiledAdblock {
            engine,
            rule_count: total_rules,
            rule_stats,
            source_meta,
            rule_sources,
            domain_cosmetics,
        };
        if include_external && (Self::has_downloaded_external_filters(settings, data_dir) || total_rules >= 500) {
            save_snapshot(data_dir, &fp, &compiled);
        }
        compiled
    }

    fn host_matches_allowlist(host: &str, allowlist: &[String]) -> bool {
        let lower = host.trim().trim_end_matches('.').to_ascii_lowercase();
        allowlist
            .iter()
            .any(|entry| lower.strip_suffix(entry.as_str()).is_some_and(|prefix| prefix.is_empty() || prefix.ends_with('.')))
    }

    pub fn is_domain_allowlisted(&self, source_host: &str, req_host: &str) -> bool {
        let state = self.allowlist.load();
        if state.entries.is_empty() && !state.inverted {
            return false;
        }
        let target = if !source_host.is_empty() {
            source_host
        } else {
            req_host
        };
        let in_list = Self::host_matches_allowlist(target, &state.entries)
            || Self::host_matches_allowlist(req_host, &state.entries);
        if state.inverted {
            !in_list
        } else {
            in_list
        }
    }

    pub fn check_request(
        &self,
        url: &str,
        source_url: &str,
        request_type: &str,
        method: &str,
        source_host: &str,
        req_host: &str,
    ) -> AdblockDecision {
        let state = self.inner.load();

        // Allowlist check
        let allowlist = self.allowlist.load();
        if !allowlist.entries.is_empty() || allowlist.inverted {
            let target = if !source_host.is_empty() {
                source_host
            } else {
                req_host
            };
            let in_list = Self::host_matches_allowlist(target, &allowlist.entries)
                || Self::host_matches_allowlist(req_host, &allowlist.entries);
            let skip = if allowlist.inverted {
                !in_list
            } else {
                in_list
            };
            if skip {
                return AdblockDecision {
                    blocked: false,
                    is_tracker: false,
                    rule: None,
                    filter_list: Some("白名单".to_string()),
                    exception: Some("Allowlisted domain".to_string()),
                    redirect: None,
                    rewritten_url: None,
                };
            }
        }

        let effective_source = if source_url.is_empty() { url } else { source_url };
        let Ok(req) = AdblockRequest::new(url, effective_source, request_type, method) else {
            return AdblockDecision {
                blocked: false,
                is_tracker: false,
                rule: None,
                filter_list: None,
                exception: None,
                redirect: None,
                rewritten_url: None,
            };
        };

        let result = state.engine.check_network_request(&req);
        if result.should_block() {
            let (rule_raw, filter_list, list_is_privacy) = if let Some(flt) = result.filter {
                let raw = flt.raw_line.clone().unwrap_or_else(|| flt.to_string());
                let (list_name, is_priv) = flt
                    .source_location
                    .as_ref()
                    .and_then(|loc| state.source_meta.get(&(loc.source_index as usize)))
                    .cloned()
                    .unwrap_or_else(|| ("AdGod 规则引擎".to_string(), false));
                (raw, list_name, is_priv)
            } else {
                ("$important".to_string(), "AdGod 规则引擎".to_string(), false)
            };
            let is_tracker = list_is_privacy || looks_like_tracker(url, Some(&rule_raw));
            return AdblockDecision {
                blocked: true,
                is_tracker,
                rule: Some(rule_raw),
                filter_list: Some(filter_list),
                exception: None,
                redirect: result.redirect,
                rewritten_url: None,
            };
        }

        if let Some(exc) = result.exception {
            let exc_raw = exc.raw_line.clone().unwrap_or_else(|| exc.to_string());
            let source = exc
                .source_location
                .as_ref()
                .and_then(|loc| state.source_meta.get(&(loc.source_index as usize)))
                .map(|(n, _)| n.clone());
            return AdblockDecision {
                blocked: false,
                is_tracker: false,
                rule: Some(exc_raw.clone()),
                filter_list: source,
                exception: Some(exc_raw),
                redirect: None,
                rewritten_url: result.rewritten_url,
            };
        }

        AdblockDecision {
            blocked: false,
            is_tracker: false,
            rule: None,
            filter_list: None,
            exception: None,
            redirect: None,
            rewritten_url: result.rewritten_url,
        }
    }

    pub fn get_csp_directives(
        &self,
        url: &str,
        source_url: &str,
        request_type: &str,
        method: &str,
        source_host: &str,
        req_host: &str,
    ) -> Option<String> {
        if !matches!(request_type, "document" | "subdocument") {
            return None;
        }
        if self.is_domain_allowlisted(source_host, req_host) {
            return None;
        }
        let state = self.inner.load();
        let effective_source = if source_url.is_empty() { url } else { source_url };
        let req = AdblockRequest::new(url, effective_source, request_type, method).ok()?;
        state
            .engine
            .get_csp_directives(&req)
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    }

    pub fn get_cosmetic_css(&self, url: &str) -> Vec<String> {
        let state = self.inner.load();
        let res = state.engine.url_cosmetic_resources(url);
        // Scriptlets are not CSS; only return the engine's hide selectors.
        res.hide_selectors.into_iter().collect()
    }

    pub fn get_cosmetic_css_for_html(&self, url: &str, html: &str) -> Vec<String> {
        let state = self.inner.load();
        let res = state.engine.url_cosmetic_resources(url);
        let mut selectors: Vec<String> = res.hide_selectors.into_iter().collect();
        if !res.generichide {
            let (classes, ids) = extract_html_classes_and_ids(html);
            if !classes.is_empty() || !ids.is_empty() {
                let mut seen: std::collections::HashSet<String> =
                    selectors.iter().cloned().collect();
                for sel in state
                    .engine
                    .hidden_class_id_selectors(&classes, &ids, &res.exceptions)
                {
                    if seen.insert(sel.clone()) {
                        selectors.push(sel);
                    }
                }
            }
        }
        selectors
    }

    pub fn get_page_cosmetics(&self, url: &str, host: &str, html: &str) -> PageCosmetics {
        const MAX_DOM_SHIELD_SELECTORS: usize = 256;
        let state = self.inner.load();
        let res = state.engine.url_cosmetic_resources(url);

        let mut css_selectors: Vec<String> = res.hide_selectors.iter().cloned().collect();
        let mut css_seen: std::collections::HashSet<String> =
            css_selectors.iter().cloned().collect();
        if !res.generichide {
            let (classes, ids) = extract_html_classes_and_ids(html);
            if !classes.is_empty() || !ids.is_empty() {
                for sel in state
                    .engine
                    .hidden_class_id_selectors(&classes, &ids, &res.exceptions)
                {
                    if css_seen.insert(sel.clone()) {
                        css_selectors.push(sel);
                    }
                }
            }
        }

        // Merge builtin/user domain selectors with engine-resolved domain selectors
        // (which include external subscriptions with `#@#` and `~domain` already applied).
        let mut dom_shield_selectors: Vec<String> = Vec::new();
        let mut shield_seen: std::collections::HashSet<String> = std::collections::HashSet::new();
        let mut push_shield = |sel: &str| {
            let s = sel.trim();
            if dom_shield_selectors.len() >= MAX_DOM_SHIELD_SELECTORS
                || s.is_empty()
                || s.starts_with("+js(")
                || s.contains(['{', '}', '<'])
            {
                return;
            }
            if shield_seen.insert(s.to_string()) {
                dom_shield_selectors.push(s.to_string());
            }
        };
        for sel in self.get_domain_cosmetic_selectors(host) {
            push_shield(&sel);
        }
        for sel in &res.hide_selectors {
            push_shield(sel);
        }

        PageCosmetics {
            css_selectors,
            dom_shield_selectors,
            injected_script: res.injected_script.trim().to_string(),
        }
    }

    pub fn get_domain_cosmetic_selectors(&self, host: &str) -> Vec<String> {
        let trimmed = host.trim().trim_end_matches('.');
        let clean: std::borrow::Cow<'_, str> = if trimmed.bytes().any(|b| b.is_ascii_uppercase()) {
            std::borrow::Cow::Owned(trimmed.to_ascii_lowercase())
        } else {
            std::borrow::Cow::Borrowed(trimmed)
        };
        let clean = clean.as_ref();
        let state = self.inner.load();
        let mut active: Vec<&str> = Vec::new();
        let mut exceptions: std::collections::HashSet<&str> = std::collections::HashSet::new();

        for (domains, selector, is_exception) in &state.domain_cosmetics {
            let matches =
                |d: &str| clean == d || clean.strip_suffix(d).is_some_and(|p| p.ends_with('.'));
            let excluded = domains.iter().filter_map(|d| d.strip_prefix('~')).any(matches);
            let mut included = domains.iter().filter(|d| !d.starts_with('~')).peekable();
            if excluded || (included.peek().is_some() && !included.any(|d| matches(d))) {
                continue;
            }
            let sel = selector.as_str();
            if *is_exception {
                exceptions.insert(sel);
            } else if !active.contains(&sel) {
                active.push(sel);
            }
        }
        active
            .into_iter()
            .filter(|s| !exceptions.contains(s))
            .map(str::to_string)
            .collect()
    }
}

fn extract_html_classes_and_ids(html: &str) -> (Vec<String>, Vec<String>) {
    use once_cell::sync::Lazy;
    use regex::Regex;
    use std::collections::HashSet;

    const MAX_TOKENS: usize = 2048;
    static CLASS_RE: Lazy<Regex> =
        Lazy::new(|| Regex::new(r#"(?i)\bclass\s*=\s*(?:"([^"]*)"|'([^']*)')"#).unwrap());
    static ID_RE: Lazy<Regex> =
        Lazy::new(|| Regex::new(r#"(?i)\bid\s*=\s*(?:"([^"]*)"|'([^']*)')"#).unwrap());

    let mut classes = Vec::new();
    let mut seen_classes = HashSet::new();
    for cap in CLASS_RE.captures_iter(html) {
        let raw = cap
            .get(1)
            .or_else(|| cap.get(2))
            .map(|m| m.as_str())
            .unwrap_or("");
        for token in raw.split_whitespace() {
            if seen_classes.insert(token) {
                classes.push(token.to_string());
                if classes.len() >= MAX_TOKENS {
                    break;
                }
            }
        }
        if classes.len() >= MAX_TOKENS {
            break;
        }
    }

    let mut ids = Vec::new();
    let mut seen_ids = HashSet::new();
    for cap in ID_RE.captures_iter(html) {
        let raw = cap
            .get(1)
            .or_else(|| cap.get(2))
            .map(|m| m.as_str())
            .unwrap_or("")
            .trim();
        if !raw.is_empty() && seen_ids.insert(raw) {
            ids.push(raw.to_string());
            if ids.len() >= MAX_TOKENS {
                break;
            }
        }
    }

    (classes, ids)
}

fn collect_domain_cosmetics(text: &str, out: &mut Vec<(Vec<String>, String, bool)>) {
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('!') {
            continue;
        }
        if let Some(idx) = line.find("#@#") {
            let domains: Vec<String> = line[..idx]
                .split(',')
                .map(|d| d.trim().to_ascii_lowercase())
                .filter(|d| !d.is_empty())
                .collect();
            let selector = line[idx + 3..].trim().to_string();
            if !selector.is_empty() {
                out.push((domains, selector, true));
            }
        } else if let Some(idx) = line.find("##") {
            let domains_raw = line[..idx].trim();
            if domains_raw.is_empty() {
                continue;
            }
            let domains: Vec<String> = domains_raw
                .split(',')
                .map(|d| d.trim().to_ascii_lowercase())
                .filter(|d| !d.is_empty())
                .collect();
            let selector = line[idx + 2..].trim().to_string();
            if !selector.is_empty() && !selector.starts_with("+js(") && !selector.contains(['{', '}']) {
                out.push((domains, selector, false));
            }
        }
    }
}

fn looks_like_tracker(url: &str, rule: Option<&str>) -> bool {
    let u = url.to_ascii_lowercase();
    let r = rule.unwrap_or("").to_ascii_lowercase();
    const KEYWORDS: &[&str] = &[
        "analytics",
        "tracking",
        "tracker",
        "telemetry",
        "pixel",
        "beacon",
        "hm.baidu",
        "mmstat",
        "umeng",
        "cnzz",
        "hotjar",
        "mixpanel",
        "amplitude",
        "scorecardresearch",
        "clarity.ms",
        "bugly",
        "sentry",
        "growingio",
        "sensorsdata",
        "talkingdata",
    ];
    KEYWORDS.iter().any(|k| u.contains(k) || r.contains(k))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::models::UserRuleEntry;
    use uuid::Uuid;

    #[test]
    fn allowlist_requires_a_label_boundary() {
        let entries = [String::from("example.com")];
        assert!(AdblockManager::host_matches_allowlist("A.Example.com.", &entries));
        assert!(!AdblockManager::host_matches_allowlist("notexample.com", &entries));
    }


    #[test]
    fn site_ad_containers_are_scoped_to_the_expected_host() {
        let manager = AdblockManager::new_fast(&AppSettings::default());
        for (host, marker) in [
            ("www.baidu.com", "ec-tuiguang"),
            ("www.baidu.com", "data-landurl"),
            ("news.163.com", "area_column_ad"),
            ("news.sina.com.cn", "hot_list_ad"),
            ("www.bilibili.com", "palette-button-adcard"),
        ] {
            assert!(manager.get_domain_cosmetic_selectors(host).iter().any(|s| s.contains(marker)));
        }
        assert!(manager.get_domain_cosmetic_selectors("example.org").is_empty());
    }

    #[test]
    fn cosmetic_domains_respect_negative_scopes_and_scriptlets() {
        let mut settings = AppSettings::default();
        for (i, rule) in ["example.test,~news.example.test##.promo", "~example.test##.elsewhere", "example.test##+js(noop)", "shop.example.test#@#.promo"].iter().enumerate() {
            settings.ad_blocker.user_rules.push(UserRuleEntry {
                id: i.to_string(), rule: rule.to_string(), enabled: true, comment: None,
            });
        }
        let manager = AdblockManager::new_fast(&settings);
        assert_eq!(manager.get_domain_cosmetic_selectors("www.example.test"), [".promo"]);
        assert_eq!(manager.get_domain_cosmetic_selectors("other.test"), [".elsewhere"]);
        assert!(manager.get_domain_cosmetic_selectors("news.example.test").is_empty());
        assert!(manager.get_domain_cosmetic_selectors("shop.example.test").is_empty());
    }

    #[test]
    fn blocks_ads_respects_allowlist_and_hot_reloads() {
        let tmp = std::env::temp_dir().join(format!("rg_ab_test_{}", Uuid::new_v4()));
        let _ = fs::create_dir_all(tmp.join("filters"));
        let mut settings = AppSettings::default();
        let manager = AdblockManager::new(&settings, &tmp);
        assert!(manager.total_rules() > 100);

        // Ad blocked
        let d1 = manager.check_request(
            "https://pagead2.googlesyndication.com/pagead/js/adsbygoogle.js",
            "https://example.com/",
            "script",
            "GET",
            "example.com",
            "pagead2.googlesyndication.com",
        );
        assert!(d1.blocked);
        assert!(d1.rule.is_some());

        // Tracker blocked and classified
        let d2 = manager.check_request(
            "https://www.google-analytics.com/analytics.js",
            "https://example.com/",
            "script",
            "GET",
            "example.com",
            "www.google-analytics.com",
        );
        assert!(d2.blocked);
        assert!(d2.is_tracker);

        // Normal request allowed
        let d3 = manager.check_request(
            "https://example.com/app.js",
            "https://example.com/",
            "script",
            "GET",
            "example.com",
            "example.com",
        );
        assert!(!d3.blocked);

        // Cosmetic CSS selectors present
        let sels = manager.get_cosmetic_css("https://example.com/index.html");
        assert!(sels
            .iter()
            .any(|s| s.contains(".ad-banner") || s.contains(".adsbygoogle")));

        // Hot reload with allowlist exception
        settings.ad_blocker.allowlist.push("example.com".into());
        settings.ad_blocker.user_rules.push(UserRuleEntry {
            id: "u1".into(),
            rule: "||custom-blocked.test^".into(),
            enabled: true,
            comment: None,
        });
        manager.reload(&settings, &tmp);

        let d4 = manager.check_request(
            "https://pagead2.googlesyndication.com/pagead/js/adsbygoogle.js",
            "https://example.com/",
            "script",
            "GET",
            "example.com",
            "pagead2.googlesyndication.com",
        );
        assert!(!d4.blocked);

        let d5 = manager.check_request(
            "https://custom-blocked.test/ad.js",
            "https://other.org/",
            "script",
            "GET",
            "other.org",
            "custom-blocked.test",
        );
        assert!(d5.blocked);
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn blocks_huang1111_monetag_ads_and_cosmetic_rules() {
        let tmp = std::env::temp_dir().join(format!("rg_h1111_test_{}", Uuid::new_v4()));
        let _ = fs::create_dir_all(tmp.join("filters"));
        let settings = AppSettings::default();
        let manager = AdblockManager::new(&settings, &tmp);

        let blocked_cases = [
            ("https://nap5k.com/tag.min.js", "script"),
            ("https://n6wxm.com/vignette.min.js", "script"),
            ("https://my.rtmark.net/gid.js", "xmlhttprequest"),
            ("https://ldrws.com/401/12534525?oo=1", "xmlhttprequest"),
            ("https://ldrws.com/500/12534525", "xmlhttprequest"),
            ("https://ldrws.com/impression/abc", "image"),
            ("https://jhnwr.com/400/10209829", "xmlhttprequest"),
            ("https://aichouphaugn.com/www/images/ad.png", "image"),
            // Rotated unknown third-party domains matching generic rules
            ("https://random-ad-cdn.example/vignette.min.js", "script"),
            ("https://rotated-zone.example/tag.min.js", "script"),
            ("https://rotated-zone.example/500/99999999", "xmlhttprequest"),
            ("https://rotated-zone.example/impression/xyz", "image"),
        ];
        for (url, rtype) in blocked_cases {
            let host = url::Url::parse(url).unwrap().host_str().unwrap().to_string();
            let d = manager.check_request(
                url,
                "https://pan.huang1111.cn/login",
                rtype,
                "GET",
                "pan.huang1111.cn",
                &host,
            );
            assert!(d.blocked, "Expected blocked: {url} ({rtype})");
        }

        // Legitimate first-party requests stay allowed
        let ok = manager.check_request(
            "https://pan.huang1111.cn/api/v3/site/config",
            "https://pan.huang1111.cn/login",
            "xmlhttprequest",
            "GET",
            "pan.huang1111.cn",
            "pan.huang1111.cn",
        );
        assert!(!ok.blocked);

        let sels = manager.get_domain_cosmetic_selectors("pan.huang1111.cn");
        assert!(sels.iter().any(|s| s == "html > iframe"));
        assert!(sels.iter().any(|s| s == "body > iframe[style*=\"2147483647\"]"));
        assert!(sels.iter().any(|s| s == "[data-cloudreve-ad-control]"));
        assert!(sels.iter().any(|s| s == "[data-cloudreve-vignette-frame]"));
        assert!(sels.iter().any(|s| s == "[class*=\"cloudreve-ad-region\"]"));
        assert!(sels.iter().any(|s| s == "meta#cloudreve-vignette-original"));

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn generic_cosmetic_css_matches_html_classes_and_respects_exceptions() {
        let tmp = std::env::temp_dir().join(format!("rg_generic_cos_{}", Uuid::new_v4()));
        let _ = fs::create_dir_all(tmp.join("filters"));
        let mut settings = AppSettings::default();
        settings.ad_blocker.user_rules.push(crate::config::models::UserRuleEntry {
            id: "exc-1".into(),
            rule: "allow.example.test#@#.ad-banner".into(),
            enabled: true,
            comment: None,
        });
        let manager = AdblockManager::new(&settings, &tmp);

        let with_ads = r#"<html><body><div class="ad-banner foo"></div><div class='sponsored-ad'></div><div id="clean"></div></body></html>"#;
        let matched = manager.get_cosmetic_css_for_html("https://www.bilibili.com/", with_ads);
        assert!(matched.iter().any(|s| s == ".ad-banner"), "matched={matched:?}");
        assert!(matched.iter().any(|s| s == ".sponsored-ad"), "matched={matched:?}");

        let clean_html = r#"<html><body><div id="clean" class="article"></div></body></html>"#;
        let clean = manager.get_cosmetic_css_for_html("https://clean.example.test/", clean_html);
        assert!(!clean.iter().any(|s| s == ".ad-banner"));
        assert!(!clean.iter().any(|s| s == ".sponsored-ad"));

        let excepted = manager.get_cosmetic_css_for_html("https://allow.example.test/", with_ads);
        assert!(!excepted.iter().any(|s| s == ".ad-banner"), "excepted={excepted:?}");
        assert!(excepted.iter().any(|s| s == ".sponsored-ad"), "excepted={excepted:?}");

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn scriptlets_and_external_subscription_dom_shield_work_with_exceptions() {
        let tmp = std::env::temp_dir().join(format!("rg_scriptlet_ext_{}", Uuid::new_v4()));
        fs::create_dir_all(tmp.join("filters")).unwrap();
        fs::write(
            tmp.join("filters").join("ext-sub.txt"),
            [
                "ext.example.test##.ext-banner",
                "ext.example.test##.ext-exempt",
                "ext.example.test#@#.ext-exempt",
                "ext.example.test##+js(set-constant, __adgodConst, true)",
                "ext.example.test##+js(set, __adgodAlias, 42)",
                "exc.example.test##+js(set-constant, __blockedScriptlet, true)",
                "exc.example.test#@#+js(set-constant, __blockedScriptlet, true)",
            ]
            .join("\n"),
        )
        .unwrap();

        let mut settings = AppSettings::default();
        settings.ad_blocker.subscriptions.push(crate::config::models::FilterSubscription {
            id: "ext-sub".into(),
            name: "Ext Sub".into(),
            description: String::new(),
            category: FilterCategory::Ads,
            url: "file:///ext-sub.txt".into(),
            enabled: true,
            builtin: false,
            rule_count: 7,
            last_updated: None,
            last_error: None,
        });
        let manager = AdblockManager::new(&settings, &tmp);

        let ext = manager.get_page_cosmetics("https://ext.example.test/", "ext.example.test", "<html></html>");
        assert!(
            ext.dom_shield_selectors.iter().any(|s| s == ".ext-banner"),
            "shield={:?}",
            ext.dom_shield_selectors
        );
        assert!(
            !ext.dom_shield_selectors.iter().any(|s| s == ".ext-exempt"),
            "shield={:?}",
            ext.dom_shield_selectors
        );
        assert!(
            ext.injected_script.contains("__adgodConst"),
            "script={}",
            ext.injected_script
        );
        assert!(
            ext.injected_script.contains("__adgodAlias"),
            "script={}",
            ext.injected_script
        );

        let exc = manager.get_page_cosmetics("https://exc.example.test/", "exc.example.test", "<html></html>");
        assert!(
            !exc.injected_script.contains("__blockedScriptlet"),
            "script={}",
            exc.injected_script
        );

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn snapshot_cache_reuses_valid_snapshot_and_invalidates_on_change() {
        let tmp = std::env::temp_dir().join(format!("rg_snapshot_test_{}", Uuid::new_v4()));
        fs::create_dir_all(tmp.join("filters")).unwrap();
        let sub_path = tmp.join("filters").join("ext-snap.txt");
        fs::write(&sub_path, "||snap-first.example^\next.snap##.snap-ad\n").unwrap();

        let mut settings = AppSettings::default();
        settings.ad_blocker.subscriptions.push(crate::config::models::FilterSubscription {
            id: "ext-snap".into(),
            name: "Snap Sub".into(),
            description: String::new(),
            category: FilterCategory::Ads,
            url: "https://example.com/snap.txt".into(),
            enabled: true,
            builtin: false,
            rule_count: 2,
            last_updated: None,
            last_error: None,
        });

        let m1 = AdblockManager::new(&settings, &tmp);
        let snap_file = tmp.join("filters").join(SNAPSHOT_FILE_NAME);
        assert!(snap_file.exists(), "snapshot file should be persisted");
        assert!(
            m1.check_request(
                "https://snap-first.example/ad.js",
                "https://page.example/",
                "script",
                "GET",
                "page.example",
                "snap-first.example",
            )
            .blocked
        );

        // Second load hits the snapshot cache and preserves scriptlets & domain cosmetics.
        let fp = snapshot_fingerprint(&settings, &tmp);
        let loaded = try_load_snapshot(&tmp, &fp).expect("snapshot should load");
        assert_eq!(loaded.rule_count, m1.total_rules());

        let m2 = AdblockManager::new(&settings, &tmp);
        assert!(
            m2.check_request(
                "https://snap-first.example/ad.js",
                "https://page.example/",
                "script",
                "GET",
                "page.example",
                "snap-first.example",
            )
            .blocked
        );
        let cos = m2.get_page_cosmetics("https://ext.snap/", "ext.snap", "<html></html>");
        assert!(cos.dom_shield_selectors.iter().any(|s| s == ".snap-ad"));

        // Same size and timestamp, different contents.
        let modified = fs::metadata(&sub_path).unwrap().modified().unwrap();
        fs::write(&sub_path, "||snap-other.example^\next.snap##.snap-ad\n").unwrap();
        fs::File::options().write(true).open(&sub_path).unwrap().set_modified(modified).unwrap();
        assert_ne!(fp, snapshot_fingerprint(&settings, &tmp));
        fs::write(&snap_file, [0xff; 4]).unwrap();
        assert!(try_load_snapshot(&tmp, &fp).is_none());
        let _rebuilt = AdblockManager::new(&settings, &tmp);
        assert!(try_load_snapshot(&tmp, &snapshot_fingerprint(&settings, &tmp)).is_some());

        // Modifying the filter file invalidates the snapshot fingerprint.
        fs::write(
            &sub_path,
            "||snap-second.example^\n||extra-longer-rule.example^\n",
        )
        .unwrap();
        assert!(try_load_snapshot(&tmp, &snapshot_fingerprint(&settings, &tmp)).is_none());
        let m3 = AdblockManager::new(&settings, &tmp);
        assert!(
            m3.check_request(
                "https://snap-second.example/ad.js",
                "https://page.example/",
                "script",
                "GET",
                "page.example",
                "snap-second.example",
            )
            .blocked
        );

        // Toggling low_memory_mode also invalidates the snapshot.
        settings.ad_blocker.low_memory_mode = true;
        assert!(try_load_snapshot(&tmp, &snapshot_fingerprint(&settings, &tmp)).is_none());
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn low_memory_mode_still_blocks_requests_and_cosmetics() {
        let tmp = std::env::temp_dir().join(format!("rg_lowmem_test_{}", Uuid::new_v4()));
        fs::create_dir_all(tmp.join("filters")).unwrap();
        let mut settings = AppSettings::default();
        settings.ad_blocker.low_memory_mode = true;
        let manager = AdblockManager::new(&settings, &tmp);

        let d = manager.check_request(
            "https://pagead2.googlesyndication.com/pagead/js/adsbygoogle.js",
            "https://example.com/",
            "script",
            "GET",
            "example.com",
            "pagead2.googlesyndication.com",
        );
        assert!(d.blocked);
        let cos = manager.get_page_cosmetics(
            "https://www.baidu.com/",
            "www.baidu.com",
            r#"<html><body><div class="ec-tuiguang"></div></body></html>"#,
        );
        assert!(cos.dom_shield_selectors.iter().any(|s| s.contains("ec-tuiguang")));
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn supports_important_redirect_removeparam_csp_and_rule_stats() {
        let mut settings = AppSettings::default();
        settings.ad_blocker.subscriptions.clear();
        settings.ad_blocker.user_rules = vec![
            crate::config::models::UserRuleEntry {
                id: "1".into(),
                rule: "||override.example^$important".into(),
                enabled: true,
                comment: None,
            },
            crate::config::models::UserRuleEntry {
                id: "2".into(),
                rule: "@@||override.example^".into(),
                enabled: true,
                comment: None,
            },
            crate::config::models::UserRuleEntry {
                id: "3".into(),
                rule: "||stub.example/ad.js$script,redirect=noopjs".into(),
                enabled: true,
                comment: None,
            },
            crate::config::models::UserRuleEntry {
                id: "4".into(),
                rule: "||px.example/t.gif$image,redirect=1x1.gif".into(),
                enabled: true,
                comment: None,
            },
            crate::config::models::UserRuleEntry {
                id: "5".into(),
                rule: "||clean.example^$removeparam=utm_source".into(),
                enabled: true,
                comment: None,
            },
            crate::config::models::UserRuleEntry {
                id: "6".into(),
                rule: "||strict.example^$csp=script-src 'none'".into(),
                enabled: true,
                comment: None,
            },
            crate::config::models::UserRuleEntry {
                id: "7".into(),
                rule: "strict.example##.ad-box".into(),
                enabled: true,
                comment: None,
            },
            crate::config::models::UserRuleEntry {
                id: "8".into(),
                rule: "||bad.example^$nonexistentmodifier=123".into(),
                enabled: true,
                comment: None,
            },
        ];

        let manager = AdblockManager::new_fast(&settings);

        // $important overrides @@ exception
        let d_imp = manager.check_request(
            "https://override.example/a.js",
            "https://site.example/",
            "script",
            "GET",
            "site.example",
            "override.example",
        );
        assert!(d_imp.blocked, "$important must override exception");

        // $redirect=noopjs and $redirect=1x1.gif return data: URIs
        let d_js = manager.check_request(
            "https://stub.example/ad.js",
            "https://site.example/",
            "script",
            "GET",
            "site.example",
            "stub.example",
        );
        assert!(d_js.blocked);
        assert!(d_js
            .redirect
            .as_deref()
            .is_some_and(|u| u.starts_with("data:application/javascript;base64,")));

        let d_gif = manager.check_request(
            "https://px.example/t.gif",
            "https://site.example/",
            "image",
            "GET",
            "site.example",
            "px.example",
        );
        assert!(d_gif.blocked);
        assert!(d_gif
            .redirect
            .as_deref()
            .is_some_and(|u| u.starts_with("data:image/gif;base64,")));

        // $removeparam strips targeted query param while preserving others
        let d_rp = manager.check_request(
            "https://clean.example/page?utm_source=x&keep=1",
            "https://clean.example/",
            "document",
            "GET",
            "clean.example",
            "clean.example",
        );
        assert!(!d_rp.blocked);
        assert_eq!(
            d_rp.rewritten_url.as_deref(),
            Some("https://clean.example/page?keep=1")
        );

        // $csp returns directive on document and honors allowlist
        assert_eq!(
            manager
                .get_csp_directives(
                    "https://strict.example/",
                    "https://strict.example/",
                    "document",
                    "GET",
                    "strict.example",
                    "strict.example",
                )
                .as_deref(),
            Some("script-src 'none'")
        );
        settings.ad_blocker.allowlist = vec!["strict.example".into()];
        manager.update_allowlist(&settings);
        assert!(manager
            .get_csp_directives(
                "https://strict.example/",
                "https://strict.example/",
                "document",
                "GET",
                "strict.example",
                "strict.example",
            )
            .is_none());

        // Rule compilation stats reflect network, cosmetic, and skipped lines
        let stats = manager.rule_stats();
        assert_eq!(stats.total_lines, 8);
        assert_eq!(stats.network_rules, 6);
        assert_eq!(stats.cosmetic_rules, 1);
        assert_eq!(stats.skipped_rules, 1);
    }
}
