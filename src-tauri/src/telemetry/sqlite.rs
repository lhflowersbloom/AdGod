use chrono::Utc;
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

const STATS_BATCH_SIZE: usize = 256;
const RETENTION_HOURS: i64 = 30 * 24;
const MAX_PENDING_STATS: usize = 8192;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HourlyPoint {
    pub bucket_hour: i64,
    pub total_requests: u64,
    pub ads_blocked: u64,
    pub trackers_blocked: u64,
    pub threats_blocked: u64,
    pub dns_blocked: u64,
    pub bytes_saved: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CompanyStatRow {
    pub company: String,
    pub category: String,
    pub total_requests: u64,
    pub blocked_requests: u64,
    pub bytes_saved: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppStatRow {
    pub app_name: String,
    pub app_path: String,
    pub total_requests: u64,
    pub blocked_requests: u64,
    pub bytes_saved: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DomainStatRow {
    pub domain: String,
    pub total_requests: u64,
    pub blocked_requests: u64,
    pub bytes_saved: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OverviewStats {
    pub total_requests: u64,
    pub ads_blocked: u64,
    pub trackers_blocked: u64,
    pub threats_blocked: u64,
    pub dns_blocked: u64,
    pub bytes_saved: u64,
    pub timeline: Vec<HourlyPoint>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StatisticsBundle {
    pub range: String,
    pub overview: OverviewStats,
    pub companies: Vec<CompanyStatRow>,
    pub apps: Vec<AppStatRow>,
    pub domains: Vec<DomainStatRow>,
}

pub enum StatKind {
    Allowed,
    AdBlocked,
    TrackerBlocked,
    ThreatBlocked,
    DnsBlocked,
}

struct PendingStat {
    bucket_hour: i64,
    kind: StatKind,
    company: String,
    category: String,
    app_name: String,
    app_path: String,
    domain: String,
    bytes_saved: u64,
}

#[derive(Default)]
struct StatsDbMetrics {
    pending_len: AtomicUsize,
    pending_high_water: AtomicUsize,
    dropped_pending: AtomicU64,
    dropped_requeue: AtomicU64,
    flush_commits: AtomicU64,
    flush_failures: AtomicU64,
    revision: AtomicU64,
    data_version: AtomicU64,
}

#[derive(Default)]
struct WriterWakeState {
    flush_requested: bool,
    shutdown: bool,
}

struct StatsDbCore {
    conn: Mutex<Connection>,
    pending: Mutex<Vec<PendingStat>>,
    flush_lock: Mutex<()>,
    next_retry_at: Mutex<Option<std::time::Instant>>,
    retry_delay: Mutex<Duration>,
    metrics: StatsDbMetrics,
    wake_state: Mutex<WriterWakeState>,
    wake_cv: Condvar,
}

struct StatsDbLifecycle {
    core: Arc<StatsDbCore>,
    writer: Mutex<Option<std::thread::JoinHandle<()>>>,
}

impl Drop for StatsDbLifecycle {
    fn drop(&mut self) {
        {
            let mut wake = self
                .core
                .wake_state
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            wake.shutdown = true;
            self.core.wake_cv.notify_all();
        }
        if let Some(handle) = self
            .writer
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            let _ = handle.join();
        }
    }
}

#[derive(Clone)]
pub struct StatsDb {
    lifecycle: Arc<StatsDbLifecycle>,
}

impl StatsDb {
    fn core(&self) -> &StatsDbCore {
        &self.lifecycle.core
    }

    pub fn open(path: &Path) -> Result<Self, rusqlite::Error> {
        let conn = Connection::open(path)?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA wal_autocheckpoint = 1000;
             PRAGMA journal_size_limit = 16777216;
             CREATE TABLE IF NOT EXISTS hourly_stats (
                 bucket_hour INTEGER PRIMARY KEY,
                 total_requests INTEGER NOT NULL DEFAULT 0,
                 ads_blocked INTEGER NOT NULL DEFAULT 0,
                 trackers_blocked INTEGER NOT NULL DEFAULT 0,
                 threats_blocked INTEGER NOT NULL DEFAULT 0,
                 dns_blocked INTEGER NOT NULL DEFAULT 0,
                 bytes_saved INTEGER NOT NULL DEFAULT 0
             );
             CREATE TABLE IF NOT EXISTS company_stats (
                 bucket_hour INTEGER NOT NULL,
                 company TEXT NOT NULL,
                 category TEXT NOT NULL,
                 total_requests INTEGER NOT NULL DEFAULT 0,
                 blocked_requests INTEGER NOT NULL DEFAULT 0,
                 bytes_saved INTEGER NOT NULL DEFAULT 0,
                 PRIMARY KEY (bucket_hour, company)
             );
             CREATE TABLE IF NOT EXISTS app_stats (
                 bucket_hour INTEGER NOT NULL,
                 app_name TEXT NOT NULL,
                 app_path TEXT NOT NULL,
                 total_requests INTEGER NOT NULL DEFAULT 0,
                 blocked_requests INTEGER NOT NULL DEFAULT 0,
                 bytes_saved INTEGER NOT NULL DEFAULT 0,
                 PRIMARY KEY (bucket_hour, app_name)
             );
             CREATE TABLE IF NOT EXISTS domain_stats (
                 bucket_hour INTEGER NOT NULL,
                 domain TEXT NOT NULL,
                 total_requests INTEGER NOT NULL DEFAULT 0,
                 blocked_requests INTEGER NOT NULL DEFAULT 0,
                 bytes_saved INTEGER NOT NULL DEFAULT 0,
                 PRIMARY KEY (bucket_hour, domain)
             );",
        )?;
        let core = Arc::new(StatsDbCore {
            conn: Mutex::new(conn),
            pending: Mutex::new(Vec::with_capacity(STATS_BATCH_SIZE)),
            flush_lock: Mutex::new(()),
            next_retry_at: Mutex::new(None),
            retry_delay: Mutex::new(Duration::from_secs(1)),
            metrics: StatsDbMetrics::default(),
            wake_state: Mutex::new(WriterWakeState::default()),
            wake_cv: Condvar::new(),
        });
        let writer_core = core.clone();
        let writer_handle = std::thread::Builder::new()
            .name("adgod-stats-writer".into())
            .spawn(move || loop {
                let mut wake = writer_core
                    .wake_state
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                while !wake.flush_requested && !wake.shutdown {
                    wake = writer_core
                        .wake_cv
                        .wait(wake)
                        .unwrap_or_else(|e| e.into_inner());
                }
                if wake.shutdown {
                    break;
                }
                wake.flush_requested = false;
                drop(wake);
                writer_core.flush_pending_with_policy(false);
            })
            .ok();
        Ok(Self {
            lifecycle: Arc::new(StatsDbLifecycle {
                core,
                writer: Mutex::new(writer_handle),
            }),
        })
    }

    pub fn metrics(&self) -> serde_json::Value {
        self.core().metrics()
    }

    pub fn revision(&self) -> u64 {
        self.core().revision()
    }

    pub fn data_version(&self) -> u64 {
        self.core().data_version()
    }

    #[expect(clippy::too_many_arguments, reason = "preserve the existing borrowed statistics API")]
    pub fn record(
        &self,
        kind: StatKind,
        company: &str,
        category: &str,
        app_name: &str,
        app_path: &str,
        domain: &str,
        bytes_saved: u64,
    ) {
        self.core()
            .record(kind, company, category, app_name, app_path, domain, bytes_saved);
    }

    pub fn trigger_flush(&self) {
        self.core().trigger_flush();
    }

    pub fn flush_pending(&self) {
        self.core().flush_pending_with_policy(false);
    }

    pub fn flush_pending_force(&self) {
        self.core().flush_pending_with_policy(true);
    }

    pub fn compact_history(&self) -> rusqlite::Result<()> {
        self.core().compact_at(Utc::now().timestamp() / 3600)
    }

    pub fn query_bundle(&self, range: &str) -> StatisticsBundle {
        self.core().query_bundle(range)
    }

    pub fn clear(&self) {
        self.core().clear();
    }
}

impl StatsDbCore {
    fn trigger_flush(&self) {
        let mut wake = self.wake_state.lock().unwrap_or_else(|e| e.into_inner());
        if !wake.flush_requested {
            wake.flush_requested = true;
            self.wake_cv.notify_one();
        }
    }

    fn metrics(&self) -> serde_json::Value {
        serde_json::json!({
            "pendingLen": self.metrics.pending_len.load(Ordering::Relaxed),
            "pendingHighWater": self.metrics.pending_high_water.load(Ordering::Relaxed),
            "droppedPending": self.metrics.dropped_pending.load(Ordering::Relaxed),
            "droppedRequeue": self.metrics.dropped_requeue.load(Ordering::Relaxed),
            "flushCommits": self.metrics.flush_commits.load(Ordering::Relaxed),
            "flushFailures": self.metrics.flush_failures.load(Ordering::Relaxed),
            "dataVersion": self.metrics.data_version.load(Ordering::Acquire),
        })
    }

    pub fn revision(&self) -> u64 {
        self.metrics.revision.load(Ordering::Relaxed)
    }

    pub fn data_version(&self) -> u64 {
        self.metrics.data_version.load(Ordering::Acquire)
    }

    #[expect(clippy::too_many_arguments, reason = "preserve the existing borrowed statistics API")]
    pub fn record(
        &self,
        kind: StatKind,
        company: &str,
        category: &str,
        app_name: &str,
        app_path: &str,
        domain: &str,
        bytes_saved: u64,
    ) {
        self.metrics.revision.fetch_add(1, Ordering::Relaxed);
        let item = PendingStat {
            bucket_hour: Utc::now().timestamp() / 3600,
            kind,
            company: company.to_owned(),
            category: category.to_owned(),
            app_name: app_name.to_owned(),
            app_path: app_path.to_owned(),
            domain: domain.to_owned(),
            bytes_saved,
        };
        let should_flush = if let Ok(mut pending) = self.pending.lock() {
            if pending.len() >= MAX_PENDING_STATS {
                self.metrics.dropped_pending.fetch_add(1, Ordering::Relaxed);
                return;
            }
            pending.push(item);
            let len = pending.len();
            self.metrics.pending_len.store(len, Ordering::Relaxed);
            self.metrics
                .pending_high_water
                .fetch_max(len, Ordering::Relaxed);
            len >= STATS_BATCH_SIZE
        } else {
            return;
        };
        if should_flush {
            self.trigger_flush();
        }
    }

    fn flush_pending_with_policy(&self, force: bool) {
        let Ok(_flush_guard) = self.flush_lock.lock() else {
            return;
        };
        if !force {
            let next = self.next_retry_at.lock().unwrap_or_else(|e| e.into_inner());
            if next.is_some_and(|at| at > std::time::Instant::now()) {
                return;
            }
        }
        let batch = if let Ok(mut pending) = self.pending.lock() {
            if pending.is_empty() {
                self.metrics.pending_len.store(0, Ordering::Relaxed);
                return;
            }
            let batch = std::mem::take(&mut *pending);
            self.metrics.pending_len.store(0, Ordering::Relaxed);
            batch
        } else {
            return;
        };
        let Ok(mut conn) = self.conn.lock() else {
            self.metrics.flush_failures.fetch_add(1, Ordering::Relaxed);
            self.requeue(batch);
            return;
        };
        let Ok(tx) = conn.transaction() else {
            self.metrics.flush_failures.fetch_add(1, Ordering::Relaxed);
            self.requeue(batch);
            self.schedule_retry();
            return;
        };
        let mut hourly: std::collections::HashMap<i64, (i64, i64, i64, i64, i64, i64)> =
            std::collections::HashMap::new();
        let mut companies: std::collections::HashMap<(i64, &str), (&str, i64, i64, i64)> =
            std::collections::HashMap::new();
        let mut apps: std::collections::HashMap<(i64, &str), (&str, i64, i64, i64)> =
            std::collections::HashMap::new();
        let mut domains: std::collections::HashMap<(i64, &str), (i64, i64, i64)> =
            std::collections::HashMap::new();

        for item in &batch {
            let (ad, tr, th, dns, blocked) = match item.kind {
                StatKind::Allowed => (0i64, 0, 0, 0, 0),
                StatKind::AdBlocked => (1, 0, 0, 0, 1),
                StatKind::TrackerBlocked => (0, 1, 0, 0, 1),
                StatKind::ThreatBlocked => (0, 0, 1, 0, 1),
                StatKind::DnsBlocked => (0, 0, 0, 1, 1),
            };
            let bytes = item.bytes_saved as i64;
            let h = hourly.entry(item.bucket_hour).or_default();
            h.0 += 1;
            h.1 += ad;
            h.2 += tr;
            h.3 += th;
            h.4 += dns;
            h.5 += bytes;

            let c = companies
                .entry((item.bucket_hour, item.company.as_str()))
                .or_insert((item.category.as_str(), 0, 0, 0));
            c.1 += 1;
            c.2 += blocked;
            c.3 += bytes;

            let a = apps
                .entry((item.bucket_hour, item.app_name.as_str()))
                .or_insert((item.app_path.as_str(), 0, 0, 0));
            a.1 += 1;
            a.2 += blocked;
            a.3 += bytes;

            let d = domains
                .entry((item.bucket_hour, item.domain.as_str()))
                .or_default();
            d.0 += 1;
            d.1 += blocked;
            d.2 += bytes;
        }

        let write_result: rusqlite::Result<()> = (|| {
            let mut stmt_hourly = tx.prepare_cached(
                "INSERT INTO hourly_stats (bucket_hour, total_requests, ads_blocked, trackers_blocked, threats_blocked, dns_blocked, bytes_saved) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7) \
                 ON CONFLICT(bucket_hour) DO UPDATE SET \
                 total_requests = total_requests + ?2, ads_blocked = ads_blocked + ?3, trackers_blocked = trackers_blocked + ?4, \
                 threats_blocked = threats_blocked + ?5, dns_blocked = dns_blocked + ?6, bytes_saved = bytes_saved + ?7",
            )?;
            for (bucket_hour, (total, ad, tr, th, dns, bytes)) in hourly {
                stmt_hourly.execute(params![bucket_hour, total, ad, tr, th, dns, bytes])?;
            }

            let mut stmt_company = tx.prepare_cached(
                "INSERT INTO company_stats (bucket_hour, company, category, total_requests, blocked_requests, bytes_saved) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6) \
                 ON CONFLICT(bucket_hour, company) DO UPDATE SET \
                 total_requests = total_requests + ?4, blocked_requests = blocked_requests + ?5, bytes_saved = bytes_saved + ?6",
            )?;
            for ((bucket_hour, company), (category, total, blocked, bytes)) in companies {
                stmt_company.execute(params![bucket_hour, company, category, total, blocked, bytes])?;
            }

            let mut stmt_app = tx.prepare_cached(
                "INSERT INTO app_stats (bucket_hour, app_name, app_path, total_requests, blocked_requests, bytes_saved) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6) \
                 ON CONFLICT(bucket_hour, app_name) DO UPDATE SET \
                 total_requests = total_requests + ?4, blocked_requests = blocked_requests + ?5, bytes_saved = bytes_saved + ?6",
            )?;
            for ((bucket_hour, app_name), (app_path, total, blocked, bytes)) in apps {
                stmt_app.execute(params![bucket_hour, app_name, app_path, total, blocked, bytes])?;
            }

            let mut stmt_domain = tx.prepare_cached(
                "INSERT INTO domain_stats (bucket_hour, domain, total_requests, blocked_requests, bytes_saved) \
                 VALUES (?1, ?2, ?3, ?4, ?5) \
                 ON CONFLICT(bucket_hour, domain) DO UPDATE SET \
                 total_requests = total_requests + ?3, blocked_requests = blocked_requests + ?4, bytes_saved = bytes_saved + ?5",
            )?;
            for ((bucket_hour, domain), (total, blocked, bytes)) in domains {
                stmt_domain.execute(params![bucket_hour, domain, total, blocked, bytes])?;
            }
            Ok(())
        })();

        let failed = if let Err(err) = write_result {
            tracing::warn!("Stats batch write failed; retaining batch: {err}");
            true
        } else {
            false
        };
        if failed {
            let _ = tx.rollback();
            self.metrics.flush_failures.fetch_add(1, Ordering::Relaxed);
            self.requeue(batch);
            self.schedule_retry();
        } else if let Err(err) = tx.commit() {
            tracing::warn!("Stats batch commit failed: {err}");
            self.metrics.flush_failures.fetch_add(1, Ordering::Relaxed);
            self.requeue(batch);
            self.schedule_retry();
        } else {
            self.metrics.flush_commits.fetch_add(1, Ordering::Relaxed);
            self.metrics.data_version.fetch_add(1, Ordering::Release);
            if let Ok(mut next) = self.next_retry_at.lock() { *next = None; }
            if let Ok(mut delay) = self.retry_delay.lock() { *delay = Duration::from_secs(1); }
        }
    }

    fn schedule_retry(&self) {
        let mut delay = self.retry_delay.lock().unwrap_or_else(|e| e.into_inner());
        let mut next = self.next_retry_at.lock().unwrap_or_else(|e| e.into_inner());
        *next = Some(std::time::Instant::now() + *delay);
        *delay = (*delay * 2).min(Duration::from_secs(30));
    }

    // Bucket 0 contributes to all-time totals and rankings, never to the timeline.
    fn compact_at(&self, now_hour: i64) -> rusqlite::Result<()> {
        let cutoff = now_hour - RETENTION_HOURS + 1;
        let mut conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let tx = conn.transaction()?;
        tx.execute(
            "INSERT INTO hourly_stats (bucket_hour,total_requests,ads_blocked,trackers_blocked,threats_blocked,dns_blocked,bytes_saved)
             SELECT 0,COALESCE(SUM(total_requests),0),COALESCE(SUM(ads_blocked),0),COALESCE(SUM(trackers_blocked),0),COALESCE(SUM(threats_blocked),0),COALESCE(SUM(dns_blocked),0),COALESCE(SUM(bytes_saved),0)
             FROM hourly_stats WHERE bucket_hour > 0 AND bucket_hour < ?1
             HAVING COUNT(*) > 0
             ON CONFLICT(bucket_hour) DO UPDATE SET
               total_requests=total_requests+excluded.total_requests,
               ads_blocked=ads_blocked+excluded.ads_blocked,
               trackers_blocked=trackers_blocked+excluded.trackers_blocked,
               threats_blocked=threats_blocked+excluded.threats_blocked,
               dns_blocked=dns_blocked+excluded.dns_blocked,
               bytes_saved=bytes_saved+excluded.bytes_saved",
            [cutoff],
        )?;
        tx.execute("DELETE FROM hourly_stats WHERE bucket_hour > 0 AND bucket_hour < ?1", [cutoff])?;
        for (table, key, meta) in [
            ("company_stats", "company", "category"),
            ("app_stats", "app_name", "app_path"),
            ("domain_stats", "domain", ""),
        ] {
            let (columns, extra, update) = if meta.is_empty() {
                (String::new(), String::new(), String::new())
            } else {
                (format!(",{meta}"), format!(",MAX({meta})"), format!(",{meta}=MAX({meta},excluded.{meta})"))
            };
            tx.execute(&format!("INSERT INTO {table} (bucket_hour,{key}{columns},total_requests,blocked_requests,bytes_saved)
                SELECT 0,{key}{extra},SUM(total_requests),SUM(blocked_requests),SUM(bytes_saved)
                FROM {table} WHERE bucket_hour > 0 AND bucket_hour < ?1 GROUP BY {key}
                ON CONFLICT(bucket_hour,{key}) DO UPDATE SET
                    total_requests=total_requests+excluded.total_requests,
                    blocked_requests=blocked_requests+excluded.blocked_requests,
                    bytes_saved=bytes_saved+excluded.bytes_saved{update}"), [cutoff])?;
            tx.execute(&format!("DELETE FROM {table} WHERE bucket_hour > 0 AND bucket_hour < ?1"), [cutoff])?;
        }
        let result = tx.commit();
        if result.is_ok() {
            self.metrics.data_version.fetch_add(1, Ordering::Release);
        }
        result
    }

    fn requeue(&self, mut batch: Vec<PendingStat>) {
        if let Ok(mut pending) = self.pending.lock() {
            batch.append(&mut *pending);
            let dropped = batch.len().saturating_sub(MAX_PENDING_STATS);
            if dropped > 0 {
                self.metrics
                    .dropped_requeue
                    .fetch_add(dropped as u64, Ordering::Relaxed);
                batch.truncate(MAX_PENDING_STATS);
            }
            let len = batch.len();
            *pending = batch;
            self.metrics.pending_len.store(len, Ordering::Relaxed);
            self.metrics
                .pending_high_water
                .fetch_max(len, Ordering::Relaxed);
        } else {
            self.metrics
                .dropped_requeue
                .fetch_add(batch.len() as u64, Ordering::Relaxed);
            tracing::error!("Stats batch could not be requeued after SQLite failure");
        }
    }

    pub fn query_bundle(&self, range: &str) -> StatisticsBundle {
        self.flush_pending_with_policy(false);
        let now_hour = Utc::now().timestamp() / 3600;
        let min_hour = match range {
            "24h" => now_hour - 23,
            "7d" => now_hour - (7 * 24 - 1),
            "30d" => now_hour - (30 * 24 - 1),
            _ => 0,
        };

        let mut timeline = Vec::new();
        let mut total_requests = 0u64;
        let mut ads_blocked = 0u64;
        let mut trackers_blocked = 0u64;
        let mut threats_blocked = 0u64;
        let mut dns_blocked = 0u64;
        let mut bytes_saved = 0u64;
        let mut companies = Vec::new();
        let mut apps = Vec::new();
        let mut domains = Vec::new();

        if let Ok(conn) = self.conn.lock() {
            if let Ok(mut stmt) = conn.prepare(
                "SELECT bucket_hour, total_requests, ads_blocked, trackers_blocked, threats_blocked, dns_blocked, bytes_saved
                 FROM hourly_stats WHERE bucket_hour >= ?1 ORDER BY bucket_hour ASC",
            ) {
                if let Ok(rows) = stmt.query_map(params![min_hour], |r| {
                    Ok(HourlyPoint {
                        bucket_hour: r.get(0)?,
                        total_requests: r.get::<_, i64>(1)? as u64,
                        ads_blocked: r.get::<_, i64>(2)? as u64,
                        trackers_blocked: r.get::<_, i64>(3)? as u64,
                        threats_blocked: r.get::<_, i64>(4)? as u64,
                        dns_blocked: r.get::<_, i64>(5)? as u64,
                        bytes_saved: r.get::<_, i64>(6)? as u64,
                    })
                }) {
                    for p in rows.flatten() {
                        total_requests += p.total_requests;
                        ads_blocked += p.ads_blocked;
                        trackers_blocked += p.trackers_blocked;
                        threats_blocked += p.threats_blocked;
                        dns_blocked += p.dns_blocked;
                        bytes_saved += p.bytes_saved;
                        if p.bucket_hour > 0 {
                            timeline.push(p);
                        }
                    }
                }
            }

            if let Ok(mut stmt) = conn.prepare(
                "SELECT company, MAX(category), SUM(total_requests), SUM(blocked_requests), SUM(bytes_saved)
                 FROM company_stats WHERE bucket_hour >= ?1
                 GROUP BY company ORDER BY SUM(blocked_requests) DESC, SUM(total_requests) DESC LIMIT 40",
            ) {
                if let Ok(rows) = stmt.query_map(params![min_hour], |r| {
                    Ok(CompanyStatRow {
                        company: r.get(0)?,
                        category: r.get(1)?,
                        total_requests: r.get::<_, i64>(2)? as u64,
                        blocked_requests: r.get::<_, i64>(3)? as u64,
                        bytes_saved: r.get::<_, i64>(4)? as u64,
                    })
                }) {
                    companies = rows.flatten().collect();
                }
            }

            if let Ok(mut stmt) = conn.prepare(
                "SELECT app_name, MAX(app_path), SUM(total_requests), SUM(blocked_requests), SUM(bytes_saved)
                 FROM app_stats WHERE bucket_hour >= ?1
                 GROUP BY app_name ORDER BY SUM(total_requests) DESC LIMIT 40",
            ) {
                if let Ok(rows) = stmt.query_map(params![min_hour], |r| {
                    Ok(AppStatRow {
                        app_name: r.get(0)?,
                        app_path: r.get(1)?,
                        total_requests: r.get::<_, i64>(2)? as u64,
                        blocked_requests: r.get::<_, i64>(3)? as u64,
                        bytes_saved: r.get::<_, i64>(4)? as u64,
                    })
                }) {
                    apps = rows.flatten().collect();
                }
            }

            if let Ok(mut stmt) = conn.prepare(
                "SELECT domain, SUM(total_requests), SUM(blocked_requests), SUM(bytes_saved)
                 FROM domain_stats WHERE bucket_hour >= ?1
                 GROUP BY domain ORDER BY SUM(blocked_requests) DESC, SUM(total_requests) DESC LIMIT 60",
            ) {
                if let Ok(rows) = stmt.query_map(params![min_hour], |r| {
                    Ok(DomainStatRow {
                        domain: r.get(0)?,
                        total_requests: r.get::<_, i64>(1)? as u64,
                        blocked_requests: r.get::<_, i64>(2)? as u64,
                        bytes_saved: r.get::<_, i64>(3)? as u64,
                    })
                }) {
                    domains = rows.flatten().collect();
                }
            }
        }

        StatisticsBundle {
            range: range.to_string(),
            overview: OverviewStats {
                total_requests,
                ads_blocked,
                trackers_blocked,
                threats_blocked,
                dns_blocked,
                bytes_saved,
                timeline,
            },
            companies,
            apps,
            domains,
        }
    }

    pub fn clear(&self) {
        let Ok(_flush_guard) = self.flush_lock.lock() else {
            return;
        };
        if let Ok(mut conn) = self.conn.lock() {
            let mut pending = self.pending.lock().unwrap_or_else(|e| e.into_inner());
            let result = conn.transaction().and_then(|tx| {
                tx.execute_batch(
                "DELETE FROM hourly_stats;
                 DELETE FROM company_stats;
                 DELETE FROM app_stats;
                 DELETE FROM domain_stats;",
                )?;
                tx.commit()
            });
            if let Err(err) = result {
                tracing::warn!("Failed to clear statistics: {err}");
                return;
            }
            pending.clear();
            self.metrics.pending_len.store(0, Ordering::Relaxed);
            self.metrics.data_version.fetch_add(1, Ordering::Release);
            *self.next_retry_at.lock().unwrap_or_else(|e| e.into_inner()) = None;
            *self.retry_delay.lock().unwrap_or_else(|e| e.into_inner()) = Duration::from_secs(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    fn test_db() -> (StatsDb, std::path::PathBuf) {
        let path = std::env::temp_dir().join(format!("adgod_stats_{}.db", Uuid::new_v4()));
        (StatsDb::open(&path).unwrap(), path)
    }

    #[test]
    fn empty_maintenance_and_exact_retention_boundary() {
        let db = StatsDb::open(Path::new(":memory:")).unwrap();
        db.core().compact_at(1000).unwrap();
        let hours = || {
            let conn = db.core().conn.lock().unwrap();
            let mut stmt = conn.prepare("SELECT bucket_hour FROM hourly_stats ORDER BY bucket_hour").unwrap();
            let rows = stmt.query_map([], |row| row.get::<_, i64>(0)).unwrap();
            rows.collect::<rusqlite::Result<Vec<_>>>().unwrap()
        };
        assert!(hours().is_empty());
        for hour in [280, 281] {
            db.record(StatKind::Allowed, "c", "d", "a", "p", "example.test", 0);
            db.core().pending.lock().unwrap().last_mut().unwrap().bucket_hour = hour;
        }
        db.flush_pending();
        db.core().compact_at(1000).unwrap();
        db.core().compact_at(1000).unwrap();
        assert_eq!(hours(), [0, 281]);
        let overview = db.query_bundle("all").overview;
        assert_eq!(overview.total_requests, 2);
        assert_eq!(overview.timeline.len(), 1);
        assert_eq!(overview.timeline[0].bucket_hour, 281);
    }

    #[test]
    fn compact_rollback_on_domain_delete_failure_and_retry() {
        let db = StatsDb::open(Path::new(":memory:")).unwrap();
        for (hour, kind, bytes) in [
            (280, StatKind::AdBlocked, 10),
            (281, StatKind::Allowed, 20),
        ] {
            db.record(kind, "c", "d", "a", "p", "example.test", bytes);
            db.core().pending.lock().unwrap().last_mut().unwrap().bucket_hour = hour;
        }
        db.flush_pending();

        let snapshot = || -> [Vec<(i64, i64, i64, i64)>; 4] {
            let conn = db.core().conn.lock().unwrap();
            let read = |sql: &str| -> Vec<(i64, i64, i64, i64)> {
                let mut stmt = conn.prepare(sql).unwrap();
                stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
                    .unwrap()
                    .collect::<rusqlite::Result<Vec<_>>>()
                    .unwrap()
            };
            [
                read("SELECT bucket_hour, total_requests, ads_blocked + trackers_blocked + threats_blocked + dns_blocked, bytes_saved FROM hourly_stats ORDER BY bucket_hour"),
                read("SELECT bucket_hour, total_requests, blocked_requests, bytes_saved FROM company_stats ORDER BY bucket_hour"),
                read("SELECT bucket_hour, total_requests, blocked_requests, bytes_saved FROM app_stats ORDER BY bucket_hour"),
                read("SELECT bucket_hour, total_requests, blocked_requests, bytes_saved FROM domain_stats ORDER BY bucket_hour"),
            ]
        };

        let before = std::array::from_fn(|_| vec![(280, 1, 1, 10), (281, 1, 0, 20)]);
        assert_eq!(snapshot(), before);
        let version_before = db.data_version();

        db.core()
            .conn
            .lock()
            .unwrap()
            .execute_batch(
                "CREATE TRIGGER fail_domain_delete BEFORE DELETE ON domain_stats \
                 BEGIN SELECT RAISE(ABORT, 'test delete failure'); END;",
            )
            .unwrap();
        assert!(db.core().compact_at(1000).is_err());
        assert_eq!(snapshot(), before);
        assert_eq!(db.data_version(), version_before);

        db.core()
            .conn
            .lock()
            .unwrap()
            .execute_batch("DROP TRIGGER fail_domain_delete")
            .unwrap();
        db.core().compact_at(1000).unwrap();
        let after = std::array::from_fn(|_| vec![(0, 1, 1, 10), (281, 1, 0, 20)]);
        assert_eq!(snapshot(), after);
        assert_eq!(db.data_version(), version_before + 1);

        db.core().compact_at(1000).unwrap();
        assert_eq!(snapshot(), after);
    }

    #[test]
    fn external_writer_lock_requeues_then_commits_exactly_once() {
        let (db, path) = test_db();
        db.core().conn.lock().unwrap().busy_timeout(Duration::from_millis(25)).unwrap();
        let other = Connection::open(&path).unwrap();
        other.execute_batch("BEGIN IMMEDIATE").unwrap();
        db.record(StatKind::AdBlocked, "c", "d", "a", "p", "locked.example", 42);
        db.flush_pending();
        assert_eq!(db.metrics()["flushFailures"], 1);
        assert_eq!(db.metrics()["pendingLen"], 1);
        assert!(db.core().next_retry_at.lock().unwrap().is_some());
        other.execute_batch("ROLLBACK").unwrap();
        db.flush_pending_force();
        db.flush_pending_force();
        assert_eq!(db.metrics()["flushCommits"], 1);
        assert_eq!(db.metrics()["pendingLen"], 0);
        assert!(db.core().next_retry_at.lock().unwrap().is_none());
        drop(other);
        drop(db);
        let reopened = StatsDb::open(&path).unwrap();
        let bundle = reopened.query_bundle("all");
        assert_eq!(bundle.overview.total_requests, 1);
        assert_eq!(bundle.apps[0].bytes_saved, 42);
        drop(reopened);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn failed_batch_rolls_back_and_shutdown_retries_during_backoff() {
        let db = StatsDb::open(Path::new(":memory:")).unwrap();
        db.core().conn.lock().unwrap().execute_batch("CREATE TRIGGER fail_domain BEFORE INSERT ON domain_stats BEGIN SELECT RAISE(ABORT, 'test'); END;").unwrap();
        db.record(StatKind::AdBlocked, "c", "d", "a", "p", "example.test", 42);
        db.flush_pending();
        assert!(db.core().next_retry_at.lock().unwrap().is_some());
        assert_eq!(db.core().pending.lock().unwrap().len(), 1);
        db.core().conn.lock().unwrap().execute_batch("DROP TRIGGER fail_domain").unwrap();
        *db.core().next_retry_at.lock().unwrap() = Some(std::time::Instant::now() + Duration::from_secs(30));
        assert_eq!(db.query_bundle("all").overview.total_requests, 0);
        db.flush_pending_force();
        assert!(db.core().next_retry_at.lock().unwrap().is_none());
        assert!(db.core().pending.lock().unwrap().is_empty());
        let b = db.query_bundle("all");
        assert_eq!(b.overview.total_requests, 1);
        assert_eq!(b.apps[0].bytes_saved, 42);
        assert_eq!(b.companies[0].blocked_requests, 1);
        assert_eq!(b.domains[0].total_requests, 1);
    }

    #[test]
    fn retry_backoff_caps_and_requeue_preserves_oldest_records() {
        let db = StatsDb::open(Path::new(":memory:")).unwrap();
        for seconds in [2, 4, 8, 16, 30, 30] {
            db.core().schedule_retry();
            assert_eq!(*db.core().retry_delay.lock().unwrap(), Duration::from_secs(seconds));
        }
        db.record(StatKind::Allowed, "c", "d", "a", "p", "old.test", 0);
        let batch = std::mem::take(&mut *db.core().pending.lock().unwrap());
        for _ in 0..=MAX_PENDING_STATS {
            db.record(StatKind::Allowed, "c", "d", "a", "p", "new.test", 0);
        }
        assert_eq!(db.core().pending.lock().unwrap().len(), MAX_PENDING_STATS);
        db.core().requeue(batch);
        {
            let pending = db.core().pending.lock().unwrap();
            assert_eq!(pending.len(), MAX_PENDING_STATS);
            assert_eq!(pending[0].domain, "old.test");
        }
        db.clear();
        assert!(db.core().pending.lock().unwrap().is_empty());
        assert!(db.core().next_retry_at.lock().unwrap().is_none());
        assert_eq!(*db.core().retry_delay.lock().unwrap(), Duration::from_secs(1));
    }

    #[test]
    fn metrics_track_pending_and_requeue_overflow() {
        let db = StatsDb::open(Path::new(":memory:")).unwrap();
        *db.core().next_retry_at.lock().unwrap() = Some(std::time::Instant::now() + Duration::from_secs(60));
        db.record(StatKind::Allowed, "c", "d", "a", "p", "old1.test", 0);
        db.record(StatKind::Allowed, "c", "d", "a", "p", "old2.test", 0);
        let batch = std::mem::take(&mut *db.core().pending.lock().unwrap());
        for _ in 0..(MAX_PENDING_STATS + 3) {
            db.record(StatKind::Allowed, "c", "d", "a", "p", "new.test", 0);
        }
        let before = db.metrics();
        assert_eq!(before["pendingLen"].as_u64(), Some(MAX_PENDING_STATS as u64));
        assert_eq!(before["pendingHighWater"].as_u64(), Some(MAX_PENDING_STATS as u64));
        assert_eq!(before["droppedPending"].as_u64(), Some(3));
        assert_eq!(before["droppedRequeue"].as_u64(), Some(0));
        assert_eq!(before["flushCommits"].as_u64(), Some(0));
        assert_eq!(before["flushFailures"].as_u64(), Some(0));

        db.core().requeue(batch);
        {
            let pending = db.core().pending.lock().unwrap();
            assert_eq!(pending.len(), MAX_PENDING_STATS);
            assert_eq!(pending[0].domain, "old1.test");
            assert_eq!(pending[1].domain, "old2.test");
        }
        let after = db.metrics();
        assert_eq!(after["pendingLen"].as_u64(), Some(MAX_PENDING_STATS as u64));
        assert_eq!(after["pendingHighWater"].as_u64(), Some(MAX_PENDING_STATS as u64));
        assert_eq!(after["droppedPending"].as_u64(), Some(3));
        assert_eq!(after["droppedRequeue"].as_u64(), Some(2));

        db.clear();
        let cleared = db.metrics();
        assert_eq!(cleared["pendingLen"].as_u64(), Some(0));
        assert_eq!(cleared["droppedPending"].as_u64(), Some(3));
        assert_eq!(cleared["droppedRequeue"].as_u64(), Some(2));
    }

    #[test]
    fn metrics_track_flush_rollback_and_commit() {
        let db = StatsDb::open(Path::new(":memory:")).unwrap();
        db.core().conn.lock().unwrap().execute_batch("CREATE TRIGGER fail_domain BEFORE INSERT ON domain_stats BEGIN SELECT RAISE(ABORT, 'test'); END;").unwrap();
        db.record(StatKind::AdBlocked, "c", "d", "a", "p", "example.test", 42);
        db.flush_pending();

        let failed = db.metrics();
        assert_eq!(failed["pendingLen"].as_u64(), Some(1));
        assert_eq!(failed["pendingHighWater"].as_u64(), Some(1));
        assert_eq!(failed["flushFailures"].as_u64(), Some(1));
        assert_eq!(failed["flushCommits"].as_u64(), Some(0));
        assert_eq!(failed["droppedPending"].as_u64(), Some(0));
        assert_eq!(failed["droppedRequeue"].as_u64(), Some(0));
        assert_eq!(db.query_bundle("all").overview.total_requests, 0);
        assert_eq!(db.metrics()["flushFailures"].as_u64(), Some(1));

        db.core().conn.lock().unwrap().execute_batch("DROP TRIGGER fail_domain").unwrap();
        db.flush_pending_force();

        let committed = db.metrics();
        assert_eq!(committed["pendingLen"].as_u64(), Some(0));
        assert_eq!(committed["pendingHighWater"].as_u64(), Some(1));
        assert_eq!(committed["flushFailures"].as_u64(), Some(1));
        assert_eq!(committed["flushCommits"].as_u64(), Some(1));
        assert_eq!(committed["droppedPending"].as_u64(), Some(0));
        assert_eq!(committed["droppedRequeue"].as_u64(), Some(0));
        assert_eq!(db.query_bundle("all").overview.total_requests, 1);
        assert_eq!(db.metrics()["flushCommits"].as_u64(), Some(1));
    }

    #[test]
    fn maintenance_preserves_all_time_and_recent_counts() {
        let db = StatsDb::open(Path::new(":memory:")).unwrap();
        let now = Utc::now().timestamp() / 3600;
        for hour in [now-800, now-721, now] {
            db.record(StatKind::DnsBlocked, "c", "d", "a", "p", "example.test", 42);
            db.core().pending.lock().unwrap()[0].bucket_hour = hour;
            db.flush_pending();
            db.compact_history().unwrap();
        }
        db.compact_history().unwrap();
        for (range,n) in [("all",3),("30d",1)] {
            let b = db.query_bundle(range);
            assert_eq!(b.overview.total_requests, n);
            assert_eq!(b.companies[0].blocked_requests, n);
            assert_eq!(b.apps[0].total_requests, n);
            assert_eq!(b.domains[0].bytes_saved, 42*n);
        }
        let rows: i64 = db.core().conn.lock().unwrap().query_row("SELECT COUNT(*) FROM domain_stats", [], |r| r.get(0)).unwrap();
        assert_eq!(rows,2);
    }

    #[test]
    fn flush_past_240_batches_does_not_stall() {
        let (tx,rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let db = StatsDb::open(Path::new(":memory:")).unwrap();
            for _ in 0..250 {
                db.record(StatKind::Allowed,"c","d","a","p","example.test",0);
                db.flush_pending();
            }
            tx.send(db.query_bundle("all").overview.total_requests).unwrap();
        });
        assert_eq!(rx.recv_timeout(Duration::from_secs(10)).unwrap(),250);
    }

    #[test]
    fn batch_threshold_and_explicit_flush_preserve_counts() {
        let (db, path) = test_db();
        for _ in 0..255 {
            db.record(
                StatKind::Allowed,
                "Example",
                "General",
                "test",
                "",
                "example.com",
                0,
            );
        }
        let conn = Connection::open(&path).unwrap();
        let before: i64 = conn
            .query_row(
                "SELECT COALESCE(SUM(total_requests), 0) FROM hourly_stats",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(before, 0);
        drop(conn);

        db.record(
            StatKind::Allowed,
            "Example",
            "General",
            "test",
            "",
            "example.com",
            0,
        );
        assert_eq!(db.query_bundle("24h").overview.total_requests, 256);
        drop(db);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn clear_does_not_resurrect_flushed_records() {
        let (db, path) = test_db();
        for _ in 0..256 {
            db.record(
                StatKind::AdBlocked,
                "Example",
                "Ads",
                "test",
                "",
                "example.com",
                128,
            );
        }
        db.clear();
        assert_eq!(db.query_bundle("24h").overview.total_requests, 0);
        let conn = Connection::open(&path).unwrap();
        let count: i64 = conn
            .query_row(
                "SELECT COALESCE(SUM(total_requests), 0) FROM hourly_stats",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(count, 0);
        drop(conn);
        drop(db);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn batch_pre_aggregation_preserves_exact_totals_and_metadata() {
        let (db, path) = test_db();
        for i in 0..50 {
            let (kind, bytes) = match i % 5 {
                0 => (StatKind::Allowed, 0u64),
                1 => (StatKind::AdBlocked, 100),
                2 => (StatKind::TrackerBlocked, 200),
                3 => (StatKind::ThreatBlocked, 300),
                _ => (StatKind::DnsBlocked, 400),
            };
            db.record(
                kind,
                "Acme",
                if i == 0 { "FirstCat" } else { "LaterCat" },
                "browser.exe",
                if i == 0 { "C:\\first.exe" } else { "C:\\later.exe" },
                "ads.acme.test",
                bytes,
            );
        }
        db.flush_pending_force();

        let bundle = db.query_bundle("24h");
        assert_eq!(bundle.overview.total_requests, 50);
        assert_eq!(bundle.overview.ads_blocked, 10);
        assert_eq!(bundle.overview.trackers_blocked, 10);
        assert_eq!(bundle.overview.threats_blocked, 10);
        assert_eq!(bundle.overview.dns_blocked, 10);
        assert_eq!(bundle.overview.bytes_saved, 10_000);

        let conn = Connection::open(&path).unwrap();
        let (c_cat, c_tot, c_blk, c_bytes): (String, i64, i64, i64) = conn
            .query_row(
                "SELECT category, total_requests, blocked_requests, bytes_saved FROM company_stats WHERE company = 'Acme'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .unwrap();
        assert_eq!((c_cat.as_str(), c_tot, c_blk, c_bytes), ("FirstCat", 50, 40, 10_000));

        let (a_path, a_tot, a_blk, a_bytes): (String, i64, i64, i64) = conn
            .query_row(
                "SELECT app_path, total_requests, blocked_requests, bytes_saved FROM app_stats WHERE app_name = 'browser.exe'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .unwrap();
        assert_eq!((a_path.as_str(), a_tot, a_blk, a_bytes), ("C:\\first.exe", 50, 40, 10_000));

        let (d_tot, d_blk, d_bytes): (i64, i64, i64) = conn
            .query_row(
                "SELECT total_requests, blocked_requests, bytes_saved FROM domain_stats WHERE domain = 'ads.acme.test'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!((d_tot, d_blk, d_bytes), (50, 40, 10_000));

        drop(conn);
        drop(db);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn background_writer_flushes_at_batch_threshold_and_joins_cleanly_on_drop() {
        let (db, path) = test_db();
        for _ in 0..STATS_BATCH_SIZE {
            db.record(
                StatKind::AdBlocked,
                "Acme",
                "Ads",
                "app.exe",
                "",
                "ads.acme.test",
                64,
            );
        }
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while db.metrics()["flushCommits"].as_u64().unwrap_or(0) < 1
            && std::time::Instant::now() < deadline
        {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(
            db.metrics()["flushCommits"].as_u64().unwrap_or(0) >= 1,
            "background writer did not commit batch in time: {:?}",
            db.metrics()
        );
        let conn = Connection::open(&path).unwrap();
        let total: i64 = conn
            .query_row(
                "SELECT COALESCE(SUM(total_requests), 0) FROM hourly_stats",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(total, STATS_BATCH_SIZE as i64);
        drop(conn);
        drop(db);
        std::fs::remove_file(path).unwrap();
    }
}
