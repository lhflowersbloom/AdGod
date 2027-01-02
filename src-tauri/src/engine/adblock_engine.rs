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

const SNAPSHOT_VERSION: &str = "v5";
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
        let mut source_totals: HashMap<usize, usize> = HashMap::new();
        let mut domain_cosmetics: Vec<(Vec<String>, String, bool)> = Vec::new();
        let mut total_rules = 0usize;
        let opts = ParseOptions::default();

        let fp = visit_snapshot_inputs(settings, data_dir, include_external, |sub, text| {
            if sub.builtin || sub.url.starts_with("builtin://") {
                collect_domain_cosmetics(&text, &mut domain_cosmetics);
            }
            let source_total = Self::count_rules(&text);
            total_rules += source_total;
            let is_privacy = sub.category == FilterCategory::Privacy;
            let rec = filter_set.add_filter_list(text, opts);
            source_meta.insert(rec.source_index, (sub.name.clone(), is_privacy));
            source_totals.insert(rec.source_index, source_total);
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
            let source_total = Self::count_rules(&user_text);
            total_rules += source_total;
            let rec = filter_set.add_filter_list(user_text, opts);
            source_meta.insert(rec.source_index, ("用户规则".to_string(), false));
            source_totals.insert(rec.source_index, source_total);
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
                let network = info.network_filter_count as usize;
                let cosmetic = info.cosmetic_filter_count as usize;
                let source_total = source_totals
                    .get(&idx)
                    .copied()
                    .unwrap_or_else(|| network.saturating_add(cosmetic));
                // adblock's parse_error/invalid_lines also include comments
                // (`! ...`) and preprocessor headers (`[Adblock Plus ...]`),
                // while our total-line accounting deliberately excludes them.
                // Derive per-source skipped counts from counted rule lines so
                // the per-source numbers always add up to the global total,
                // and only surface real offending rules as samples.
                let invalid_rules = source_total.saturating_sub(network.saturating_add(cosmetic));
                let invalid_samples: Vec<String> = info
                    .invalid_lines
                    .iter()
                    .filter(|line| {
                        let trimmed = line.trim();
                        !trimmed.is_empty()
                            && !trimmed.starts_with('!')
                            && !trimmed.starts_with('[')
                    })
                    .take(INVALID_SAMPLE_LIMIT)
                    .map(|l| truncate_invalid_sample(l))
                    .collect();
                RuleSourceExplain {
                    name,
                    is_privacy,
                    network_rules: network,
                    cosmetic_rules: cosmetic,
                    invalid_rules,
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
#[path = "adblock_engine_tests.rs"]
mod tests;
