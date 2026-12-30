use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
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

#[derive(Default)]
struct LogBusMetrics {
    pending_len: AtomicUsize,
    pending_high_water: AtomicUsize,
    dropped_pending: AtomicU64,
    evicted_history: AtomicU64,
    revision: AtomicU64,
}

#[derive(Clone)]
pub struct LogBus {
    history: Arc<Mutex<VecDeque<FilterLogEvent>>>,
    pending: Arc<Mutex<Vec<FilterLogEvent>>>,
    metrics: Arc<LogBusMetrics>,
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
            metrics: Arc::new(LogBusMetrics::default()),
        }
    }

    pub fn push(&self, event: FilterLogEvent) {
        self.metrics.revision.fetch_add(1, Ordering::Relaxed);
        if let Ok(mut hist) = self.history.lock() {
            if hist.len() >= MAX_LOG_ENTRIES {
                hist.pop_back();
                self.metrics.evicted_history.fetch_add(1, Ordering::Relaxed);
            }
            hist.push_front(event.clone());
        }
        if let Ok(mut pend) = self.pending.lock() {
            if pend.len() < MAX_PENDING_ENTRIES {
                pend.push(event);
                let len = pend.len();
                self.metrics.pending_len.store(len, Ordering::Relaxed);
                self.metrics
                    .pending_high_water
                    .fetch_max(len, Ordering::Relaxed);
            } else {
                self.metrics.dropped_pending.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    pub fn drain_pending(&self) -> Vec<FilterLogEvent> {
        if let Ok(mut pend) = self.pending.lock() {
            if pend.is_empty() {
                self.metrics.pending_len.store(0, Ordering::Relaxed);
                return Vec::new();
            }
            let drained = std::mem::take(&mut *pend);
            self.metrics.pending_len.store(0, Ordering::Relaxed);
            return drained;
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
            self.metrics.pending_len.store(0, Ordering::Relaxed);
        }
    }

    pub fn metrics(&self) -> serde_json::Value {
        serde_json::json!({
            "pendingLen": self.metrics.pending_len.load(Ordering::Relaxed),
            "pendingHighWater": self.metrics.pending_high_water.load(Ordering::Relaxed),
            "droppedPending": self.metrics.dropped_pending.load(Ordering::Relaxed),
            "evictedHistory": self.metrics.evicted_history.load(Ordering::Relaxed),
        })
    }

    pub fn revision(&self) -> u64 {
        self.metrics.revision.load(Ordering::Relaxed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_event(i: usize) -> FilterLogEvent {
        FilterLogEvent::new(
            "HTTP",
            "GET",
            format!("https://example.test/{i}"),
            "example.test",
            "script",
            LogStatus::Allowed,
            Some(200),
            "test",
            "Example",
            "General",
            None,
            None,
            vec![],
            0,
            1,
        )
    }

    #[test]
    fn pending_overflow_tracks_drop_and_high_water() {
        let bus = LogBus::new();
        for i in 0..(MAX_PENDING_ENTRIES + 5) {
            bus.push(test_event(i));
        }
        let before = bus.metrics();
        assert_eq!(before["pendingLen"].as_u64(), Some(MAX_PENDING_ENTRIES as u64));
        assert_eq!(before["pendingHighWater"].as_u64(), Some(MAX_PENDING_ENTRIES as u64));
        assert_eq!(before["droppedPending"].as_u64(), Some(5));
        assert_eq!(before["evictedHistory"].as_u64(), Some(0));

        assert_eq!(bus.drain_pending().len(), MAX_PENDING_ENTRIES);
        let after_drain = bus.metrics();
        assert_eq!(after_drain["pendingLen"].as_u64(), Some(0));
        assert_eq!(after_drain["pendingHighWater"].as_u64(), Some(MAX_PENDING_ENTRIES as u64));
        assert_eq!(after_drain["droppedPending"].as_u64(), Some(5));
        assert_eq!(after_drain["evictedHistory"].as_u64(), Some(0));

        bus.push(test_event(MAX_PENDING_ENTRIES + 5));
        let after_push = bus.metrics();
        assert_eq!(after_push["pendingLen"].as_u64(), Some(1));
        assert_eq!(after_push["pendingHighWater"].as_u64(), Some(MAX_PENDING_ENTRIES as u64));

        bus.clear();
        let after_clear = bus.metrics();
        assert_eq!(after_clear["pendingLen"].as_u64(), Some(0));
        assert_eq!(after_clear["droppedPending"].as_u64(), Some(5));
    }

    #[test]
    fn history_overflow_tracks_evictions() {
        let bus = LogBus::new();
        for i in 0..(MAX_LOG_ENTRIES + 3) {
            bus.push(test_event(i));
            if (i + 1) % 500 == 0 {
                let _ = bus.drain_pending();
            }
        }
        let _ = bus.drain_pending();
        let m = bus.metrics();
        assert_eq!(m["pendingLen"].as_u64(), Some(0));
        assert_eq!(m["droppedPending"].as_u64(), Some(0));
        assert_eq!(m["evictedHistory"].as_u64(), Some(3));
        assert_eq!(bus.snapshot(MAX_LOG_ENTRIES).len(), MAX_LOG_ENTRIES);
    }
}
