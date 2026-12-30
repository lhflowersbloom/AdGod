use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use uuid::Uuid;

const MAX_LOG_ENTRIES: usize = 5000;
const MAX_PENDING_ENTRIES: usize = 1000;
const MAX_URL_BYTES: usize = 2048;
const MAX_TEXT_BYTES: usize = 512;
const MAX_ACTIONS: usize = 16;

fn truncate_text(value: String, max_bytes: usize) -> String {
    if value.len() <= max_bytes { return value; }
    let mut end = max_bytes;
    while !value.is_char_boundary(end) { end -= 1; }
    format!("{}…", &value[..end])
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum LogStatus {
    Allowed,
    Blocked,
    Modified,
    Bypassed,
    Threat,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FilterLogEvent {
    pub id: String,
    pub timestamp_ms: i64,
    pub protocol: String,
    pub method: String,
    pub url: String,
    pub domain: String,
    pub request_type: String,
    pub status: LogStatus,
    pub status_code: Option<u16>,
    pub app_name: String,
    pub company: String,
    pub category: String,
    pub rule: Option<String>,
    pub filter_list: Option<String>,
    pub stealth_actions: Vec<String>,
    pub bytes_saved: u64,
    pub duration_ms: u64,
}

impl FilterLogEvent {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        protocol: impl Into<String>,
        method: impl Into<String>,
        url: impl Into<String>,
        domain: impl Into<String>,
        request_type: impl Into<String>,
        status: LogStatus,
        status_code: Option<u16>,
        app_name: impl Into<String>,
        company: impl Into<String>,
        category: impl Into<String>,
        rule: Option<String>,
        filter_list: Option<String>,
        stealth_actions: Vec<String>,
        bytes_saved: u64,
        duration_ms: u64,
    ) -> Self {
        Self {
            id: Uuid::new_v4().to_string(),
            timestamp_ms: Utc::now().timestamp_millis(),
            protocol: protocol.into(),
            method: method.into(),
            url: truncate_text(url.into(), MAX_URL_BYTES),
            domain: truncate_text(domain.into(), MAX_TEXT_BYTES),
            request_type: truncate_text(request_type.into(), MAX_TEXT_BYTES),
            status,
            status_code,
            app_name: truncate_text(app_name.into(), MAX_TEXT_BYTES),
            company: truncate_text(company.into(), MAX_TEXT_BYTES),
            category: truncate_text(category.into(), MAX_TEXT_BYTES),
            rule: rule.map(|v| truncate_text(v, MAX_TEXT_BYTES)),
            filter_list: filter_list.map(|v| truncate_text(v, MAX_TEXT_BYTES)),
            stealth_actions: stealth_actions.into_iter().take(MAX_ACTIONS).map(|v| truncate_text(v, MAX_TEXT_BYTES)).collect(),
            bytes_saved,
            duration_ms,
        }
    }
}

#[derive(Clone)]
pub struct LogBus {
    history: Arc<Mutex<VecDeque<FilterLogEvent>>>,
    pending: Arc<Mutex<Vec<FilterLogEvent>>>,
}

impl Default for LogBus {
    fn default() -> Self {
        Self::new()
    }
}

impl LogBus {
    pub fn new() -> Self {
        Self {
            history: Arc::new(Mutex::new(VecDeque::with_capacity(MAX_LOG_ENTRIES))),
            pending: Arc::new(Mutex::new(Vec::with_capacity(128))),
        }
    }

    pub fn push(&self, event: FilterLogEvent) {
        if let Ok(mut hist) = self.history.lock() {
            if hist.len() >= MAX_LOG_ENTRIES {
                hist.pop_back();
            }
            hist.push_front(event.clone());
        }
        if let Ok(mut pend) = self.pending.lock() {
            if pend.len() < MAX_PENDING_ENTRIES {
                pend.push(event);
            }
        }
    }

    pub fn drain_pending(&self) -> Vec<FilterLogEvent> {
        if let Ok(mut pend) = self.pending.lock() {
            if pend.is_empty() {
                return Vec::new();
            }
            return std::mem::take(&mut *pend);
        }
        Vec::new()
    }

    pub fn snapshot(&self, limit: usize) -> Vec<FilterLogEvent> {
        if let Ok(hist) = self.history.lock() {
            return hist.iter().take(limit.clamp(1, MAX_LOG_ENTRIES)).cloned().collect();
        }
        Vec::new()
    }

    pub fn clear(&self) {
        if let Ok(mut hist) = self.history.lock() {
            hist.clear();
        }
        if let Ok(mut pend) = self.pending.lock() {
            pend.clear();
        }
    }
}
