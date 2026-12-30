use crate::config::models::{AppSettings, DnsBlockingMode, DnsServerPreset};
use crate::dns::cache::{DnsCache, DnsCacheStats};
use crate::dns::filter::DnsFilterEngine;
use crate::dns::upstream::{build_a_query, forward_query};
use crate::engine::company_db::lookup_company_owned;
use crate::telemetry::log_bus::{FilterLogEvent, LogBus, LogStatus};
use crate::telemetry::sqlite::{StatKind, StatsDb};
use hickory_proto::op::{Message, MessageType, ResponseCode};
use hickory_proto::rr::rdata::{A, AAAA};
use hickory_proto::rr::{RData, Record, RecordType};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::{watch, Mutex as AsyncMutex, Semaphore};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

struct RunningDns {
    port: u16,
    cancel: CancellationToken,
    handles: Vec<JoinHandle<()>>,
}

type FlightKey = (u64, String, u16, String, String, String);
type FlightResult = Result<Vec<u8>, String>;

#[derive(Clone)]
pub struct DnsService {
    filter: DnsFilterEngine,
    cache: DnsCache,
    settings: Arc<RwLock<AppSettings>>,
    log_bus: LogBus,
    stats_db: StatsDb,
    running: Arc<AsyncMutex<Option<RunningDns>>>,
    stop_token: Arc<RwLock<CancellationToken>>,
    request_slots: Arc<Semaphore>,
    flights: Arc<Mutex<HashMap<FlightKey, watch::Sender<Option<FlightResult>>>>>,
}

impl DnsService {
    pub fn new(
        settings: &AppSettings,
        data_dir: &Path,
        log_bus: LogBus,
        stats_db: StatsDb,
    ) -> Self {
        Self {
            filter: DnsFilterEngine::new(&settings.dns, data_dir),
            cache: DnsCache::new(settings.dns.cache_size),
            settings: Arc::new(RwLock::new(settings.clone())),
            log_bus,
            stats_db,
            running: Arc::new(AsyncMutex::new(None)),
            stop_token: Arc::new(RwLock::new(CancellationToken::new())),
            request_slots: Arc::new(Semaphore::new(512)),
            flights: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn sync_settings(&self, settings: &AppSettings, data_dir: &Path) {
        self.update_settings_only(settings);
        self.filter.reload(&settings.dns, data_dir);
        self.clear_cache();
    }

    pub fn update_settings_only(&self, settings: &AppSettings) {
        if let Ok(mut guard) = self.settings.write() {
            let changed = guard.dns.selected_server_id != settings.dns.selected_server_id
                || guard.dns.servers != settings.dns.servers
                || guard.dns.cache_enabled != settings.dns.cache_enabled
                || guard.dns.enabled != settings.dns.enabled
                || guard.dns.system_dns_port53 != settings.dns.system_dns_port53
                || guard.dns.blocking_mode != settings.dns.blocking_mode
                || crate::proxy::outbound::active_internal_proxy_url(&guard)
                    != crate::proxy::outbound::active_internal_proxy_url(settings);
            *guard = settings.clone();
            if changed { self.clear_cache(); }
        }
    }

    pub fn rule_count(&self) -> usize {
        self.filter.rule_count()
    }

    pub fn cache_stats(&self) -> DnsCacheStats {
        self.cache.stats()
    }

    pub fn clear_cache(&self) {
        self.cache.clear();
        if let Ok(mut flights) = self.flights.lock() {
            flights.clear();
        }
    }

    pub fn is_domain_blocked(&self, domain: &str) -> Option<String> {
        let cfg = self.settings.read().ok()?;
        if !cfg.protection_enabled || !cfg.dns.enabled {
            return None;
        }
        self.filter.check_domain(domain)
    }

    fn current_server(
        &self,
    ) -> Option<(DnsServerPreset, DnsBlockingMode, bool, bool, Option<String>)> {
        let cfg = self.settings.read().ok()?;
        let active = cfg.protection_enabled && cfg.dns.enabled;
        let server = cfg
            .dns
            .servers
            .iter()
            .find(|s| s.id == cfg.dns.selected_server_id)
            .or_else(|| cfg.dns.servers.first())
            .cloned()?;
        let proxy_url = crate::proxy::outbound::active_internal_proxy_url(&cfg);
        Some((
            server,
            cfg.dns.blocking_mode.clone(),
            cfg.dns.cache_enabled,
            active,
            proxy_url,
        ))
    }

    pub fn listening_port(&self) -> Option<u16> {
        let slot = self.running.try_lock().ok()?;
        let running = slot.as_ref()?;
        (!running.cancel.is_cancelled() && running.handles.iter().all(|h| !h.is_finished()))
            .then_some(running.port)
    }

    pub async fn start_listener(&self, port: u16) {
        if let Err(e) = self.try_start_listener(port).await {
            tracing::warn!("DNS listener: {e}");
        }
    }

    pub async fn try_start_listener(&self, port: u16) -> Result<(), String> {
        let mut slot = self.running.lock().await;
        if let Some(cur) = slot.as_ref() {
            if cur.port == port {
                if !cur.cancel.is_cancelled() && cur.handles.iter().all(|h| !h.is_finished()) {
                    return Ok(());
                }
                // A cancelled listener cannot be reused on a rapid off/on toggle.
                let old = slot.take().unwrap();
                old.cancel.cancel();
                for task in old.handles {
                    task.abort();
                    let _ = task.await;
                }
            }
        }
        // Keep the previous port alive until every new socket is ready.
        let mut sockets = Vec::new();
        for addr in [
            SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
            SocketAddr::from((Ipv6Addr::LOCALHOST, port)),
        ] {
            let udp = match UdpSocket::bind(addr).await {
                Ok(socket) => socket,
                Err(e) => return Err(format!("DNS UDP {addr}: {e}")),
            };
            let tcp = match TcpListener::bind(addr).await {
                Ok(listener) => listener,
                Err(e) => return Err(format!("DNS TCP {addr}: {e}")),
            };
            sockets.push((udp, tcp));
        }
        if let Some(prev) = slot.take() {
            prev.cancel.cancel();
            for h in prev.handles {
                let _ = tokio::time::timeout(Duration::from_secs(2), h).await;
            }
        }

        let token = CancellationToken::new();
        if let Ok(mut guard) = self.stop_token.write() {
            *guard = token.clone();
        }

        let mut handles = Vec::new();
        for (sock, listener) in sockets {
            let svc_udp = self.clone();
            let tok_udp = token.clone();
            handles.push(tokio::spawn(async move {
                    let sock = Arc::new(sock);
                    let mut buf = vec![0u8; 4096];
                    loop {
                        tokio::select! {
                            _ = tok_udp.cancelled() => break,
                            res = sock.recv_from(&mut buf) => {
                                match res {
                                    Ok((n, peer)) => {
                                        let query = buf[..n].to_vec();
                                        let s = sock.clone();
                                        let svc = svc_udp.clone();
                                        let Ok(permit) = svc.request_slots.clone().try_acquire_owned() else {
                                            continue;
                                        };
                                        tokio::spawn(async move {
                                            let _permit = permit;
                                            if let Some(resp) = svc.handle_wire_query(&query, "DNS-UDP").await {
                                                let _ = s.send_to(&resp, peer).await;
                                            }
                                        });
                                    }
                                    Err(e) => {
                                        tracing::warn!("DNS UDP recv error: {e}");
                                        break;
                                    }
                                }
                            }
                        }
                    }
            }));
            let svc_tcp = self.clone();
            let tok_tcp = token.clone();
            handles.push(tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = tok_tcp.cancelled() => break,
                        res = listener.accept() => {
                            if let Ok((mut stream, _)) = res {
                                let svc = svc_tcp.clone();
                                let Ok(permit) = svc.request_slots.clone().try_acquire_owned() else {
                                    continue;
                                };
                                tokio::spawn(async move {
                                    let _permit = permit;
                                    let mut len_buf = [0u8; 2];
                                    if tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut len_buf)).await.is_ok() {
                                        let len = u16::from_be_bytes(len_buf) as usize;
                                        if !(12..=4096).contains(&len) {
                                            return;
                                        }
                                        let mut q = vec![0u8; len];
                                        if tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut q)).await.is_ok() {
                                            if let Some(resp) = svc.handle_wire_query(&q, "DNS-TCP").await {
                                                let rlen = (resp.len() as u16).to_be_bytes();
                                                let _ = tokio::time::timeout(Duration::from_secs(5), stream.write_all(&rlen)).await;
                                                let _ = tokio::time::timeout(Duration::from_secs(5), stream.write_all(&resp)).await;
                                            }
                                        }
                                    }
                                });
                            }
                        }
                    }
                }
            }));
        }

        *slot = Some(RunningDns {
            port,
            cancel: token,
            handles,
        });
        Ok(())
    }

    pub fn stop_listener(&self) {
        if let Ok(guard) = self.stop_token.read() {
            guard.cancel();
        }
    }

    pub async fn handle_wire_query(&self, query_wire: &[u8], proto_label: &str) -> Option<Vec<u8>> {
        let start = Instant::now();
        let req = Message::from_vec(query_wire).ok()?;
        let tx_id = req.id();
        let query = req.queries().first()?;
        let domain = query.name().to_utf8().trim_end_matches('.').to_string();
        let qtype = query.query_type();
        let qtype_u16: u16 = qtype.into();
        let (company, category) = lookup_company_owned(&domain);

        let generation = self.cache.generation();
        let (server, mode, cache_enabled, active, proxy_url) = self.current_server()?;

        if active {
            if let Some(rule) = self.filter.check_domain(&domain) {
                let resp = synthesize_blocked_response(&req, &mode);
                let dur = start.elapsed().as_millis() as u64;
                self.log_bus.push(FilterLogEvent::new(
                    proto_label,
                    format!("{qtype:?}"),
                    &domain,
                    &domain,
                    "dns",
                    LogStatus::Blocked,
                    None,
                    "System DNS",
                    &company,
                    &category,
                    Some(rule),
                    Some("DNS 过滤列表".to_string()),
                    vec![],
                    256,
                    dur,
                ));
                self.stats_db.record(
                    StatKind::DnsBlocked,
                    &company,
                    &category,
                    "System DNS",
                    "",
                    &domain,
                    256,
                );
                return Some(resp);
            }
        }

        if cache_enabled {
            if let Some(cached) = self.cache.get(&domain, qtype_u16, tx_id) {
                let dur = start.elapsed().as_millis() as u64;
                self.log_bus.push(FilterLogEvent::new(
                    proto_label,
                    format!("{qtype:?}"),
                    &domain,
                    &domain,
                    "dns",
                    LogStatus::Allowed,
                    None,
                    "System DNS",
                    company,
                    category,
                    None,
                    Some("DNS Cache".to_string()),
                    vec!["Served from cache".to_string()],
                    0,
                    dur,
                ));
                return Some(cached);
            }
        }

        if !cache_enabled {
            return self.finish_dns_response(
                forward_query(&server, query_wire, proxy_url.as_deref())
                    .await
                    .map_err(|err| err.to_string()),
                &query,
                &domain,
                qtype,
                &company,
                &category,
                &server,
                false,
                generation,
                start,
                proto_label,
                tx_id,
            );
        }

        let flight_key = (
            generation,
            server.id.clone(),
            qtype_u16,
            domain.to_ascii_lowercase(),
            proxy_url.clone().unwrap_or_default(),
            format!(
                "{:?}:{:?}:{}:{}",
                req.op_code(),
                query.query_class(),
                req.recursion_desired(),
                req.authentic_data()
            ),
        );
        let registration = {
            let mut flights = self.flights.lock().ok()?;
            if let Some(sender) = flights.get(&flight_key) {
                Some((sender.subscribe(), false))
            } else if flights.len() >= 512 {
                None
            } else {
                let (sender, receiver) = watch::channel(None);
                flights.insert(flight_key.clone(), sender);
                Some((receiver, true))
            }
        };
        let Some((mut receiver, leader)) = registration else {
            return self.finish_dns_response(
                forward_query(&server, query_wire, proxy_url.as_deref())
                    .await
                    .map_err(|err| err.to_string()),
                &query,
                &domain,
                qtype,
                &company,
                &category,
                &server,
                false,
                generation,
                start,
                proto_label,
                tx_id,
            );
        };

        if leader {
            let result = forward_query(&server, query_wire, proxy_url.as_deref())
                .await
                .map_err(|err| err.to_string());
            if let Ok(mut flights) = self.flights.lock() {
                if let Some(sender) = flights.remove(&flight_key) {
                    let _ = sender.send(Some(result.clone()));
                }
            }
            self.finish_dns_response(
                result,
                &query,
                &domain,
                qtype,
                &company,
                &category,
                &server,
                cache_enabled,
                generation,
                start,
                proto_label,
                tx_id,
            )
        } else {
            let waited = tokio::time::timeout(Duration::from_secs(5), receiver.changed()).await;
            let _ = waited;
            let result = receiver.borrow().clone().unwrap_or_else(|| {
                Err("DNS upstream flight ended without a result".to_string())
            });
            self.finish_dns_response(
                result,
                &query,
                &domain,
                qtype,
                &company,
                &category,
                &server,
                cache_enabled,
                generation,
                start,
                proto_label,
                tx_id,
            )
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn finish_dns_response(
        &self,
        result: Result<Vec<u8>, String>,
        query: &hickory_proto::op::Query,
        domain: &str,
        qtype: RecordType,
        company: &str,
        category: &str,
        server: &DnsServerPreset,
        cache_enabled: bool,
        generation: u64,
        start: Instant,
        proto_label: &str,
        tx_id: u16,
    ) -> Option<Vec<u8>> {
        match result {
            Ok(resp_wire) => {
                let parsed = Message::from_vec(&resp_wire).ok();
                let cacheable = parsed.as_ref().is_some_and(|message| {
                    matches!(
                        message.response_code(),
                        ResponseCode::NoError | ResponseCode::NXDomain
                    ) && !message.truncated()
                });
                if cache_enabled && cacheable {
                    let ttl = parsed
                        .as_ref()
                        .and_then(|m| m.answers().iter().map(|r| r.ttl()).min())
                        .unwrap_or(60);
                    self.cache.insert(
                        generation,
                        domain,
                        qtype.into(),
                        resp_wire.clone(),
                        ttl,
                    );
                }
                let mut response = resp_wire;
                if response.len() >= 2 {
                    response[0..2].copy_from_slice(&tx_id.to_be_bytes());
                }
                let dur = start.elapsed().as_millis() as u64;
                self.log_bus.push(FilterLogEvent::new(
                    proto_label,
                    format!("{qtype:?}"),
                    domain,
                    domain,
                    "dns",
                    LogStatus::Allowed,
                    None,
                    "System DNS",
                    company,
                    category,
                    None,
                    Some(server.name.clone()),
                    vec![],
                    0,
                    dur,
                ));
                Some(response)
            }
            Err(err) => {
                tracing::debug!("DNS upstream error for {domain}: {err}");
                let mut servfail = Message::new();
                servfail.set_id(tx_id);
                servfail.set_message_type(MessageType::Response);
                servfail.set_response_code(ResponseCode::ServFail);
                servfail.add_query(query.clone());
                servfail.to_vec().ok()
            }
        }
    }

    /// Resolve a host through AdGod's encrypted DNS (DoH/DoT/UDP) + cache, falling back quickly to system DNS.
    pub async fn resolve_ip(&self, host: &str) -> Result<Vec<IpAddr>, String> {
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(vec![ip]);
        }
        if crate::proxy::outbound::is_lan_or_loopback(host) {
            if host.eq_ignore_ascii_case("localhost") {
                return Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]);
            }
            let addrs = tokio::net::lookup_host((host, 80))
                .await
                .map_err(|e| format!("System DNS lookup failed: {e}"))?;
            let ips: Vec<IpAddr> = addrs.map(|s| s.ip()).collect();
            return if ips.is_empty() {
                Err("No IP addresses resolved".to_string())
            } else {
                Ok(ips)
            };
        }
        let _request_permit = self
            .request_slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| "DNS resolver is busy".to_string())?;
        let generation = self.cache.generation();
        if let Some((server, _, cache_enabled, active, proxy_url)) = self.current_server() {
            if active {
                if let Ok(query) = build_a_query(host, 0x4242) {
                    let wire = if cache_enabled {
                        if let Some(c) = self.cache.get(host, RecordType::A.into(), 0x4242) {
                            Some(c)
                        } else {
                            let fresh = tokio::time::timeout(
                                Duration::from_millis(1500),
                                forward_query(&server, &query, proxy_url.as_deref()),
                            )
                            .await
                            .ok()
                            .and_then(|r| r.ok());
                            if let Some(ref w) = fresh {
                                let ttl = Message::from_vec(w)
                                    .ok()
                                    .and_then(|m| m.answers().iter().map(|r| r.ttl()).min())
                                    .unwrap_or(60);
                                self.cache
                                    .insert(generation, host, RecordType::A.into(), w.clone(), ttl);
                            }
                            fresh
                        }
                    } else {
                        tokio::time::timeout(
                            Duration::from_millis(1500),
                            forward_query(&server, &query, proxy_url.as_deref()),
                        )
                        .await
                        .ok()
                        .and_then(|r| r.ok())
                    };

                    if let Some(w) = wire {
                        if let Ok(msg) = Message::from_vec(&w) {
                            let mut ips = Vec::new();
                            for rec in msg.answers() {
                                if let RData::A(ip) = rec.data() {
                                    ips.push(IpAddr::V4(ip.0));
                                } else if let RData::AAAA(ip) = rec.data() {
                                    ips.push(IpAddr::V6(ip.0));
                                }
                            }
                            if !ips.is_empty() {
                                return Ok(ips);
                            }
                        }
                    }
                }
            }
        }
        // Fallback to OS DNS lookup
        let addrs = tokio::net::lookup_host((host, 80))
            .await
            .map_err(|e| format!("System DNS lookup failed: {e}"))?;
        let ips: Vec<IpAddr> = addrs.map(|s| s.ip()).collect();
        if ips.is_empty() {
            Err("No IP addresses resolved".to_string())
        } else {
            Ok(ips)
        }
    }
}

pub fn synthesize_blocked_response(req: &Message, mode: &DnsBlockingMode) -> Vec<u8> {
    let mut resp = Message::new();
    resp.set_id(req.id());
    resp.set_message_type(MessageType::Response);
    resp.set_op_code(req.op_code());
    resp.set_recursion_desired(req.recursion_desired());
    resp.set_recursion_available(true);

    if let Some(q) = req.queries().first() {
        resp.add_query(q.clone());
        match mode {
            DnsBlockingMode::NxDomain => {
                resp.set_response_code(ResponseCode::NXDomain);
            }
            DnsBlockingMode::ZeroIp => {
                resp.set_response_code(ResponseCode::NoError);
                match q.query_type() {
                    RecordType::A => {
                        let rec = Record::from_rdata(
                            q.name().clone(),
                            60,
                            RData::A(A(Ipv4Addr::UNSPECIFIED)),
                        );
                        resp.add_answer(rec);
                    }
                    RecordType::AAAA => {
                        let rec = Record::from_rdata(
                            q.name().clone(),
                            60,
                            RData::AAAA(AAAA(Ipv6Addr::UNSPECIFIED)),
                        );
                        resp.add_answer(rec);
                    }
                    _ => {
                        resp.set_response_code(ResponseCode::NXDomain);
                    }
                }
            }
        }
    }
    resp.to_vec().unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::upstream::build_a_query;

    #[test]
    fn synthesizes_zero_ip_and_nxdomain_and_caches() {
        let q_bytes = build_a_query("doubleclick.net", 0xABCD).unwrap();
        let q_msg = Message::from_vec(&q_bytes).unwrap();

        let zero_bytes = synthesize_blocked_response(&q_msg, &DnsBlockingMode::ZeroIp);
        let zero_msg = Message::from_vec(&zero_bytes).unwrap();
        assert_eq!(zero_msg.id(), 0xABCD);
        assert_eq!(zero_msg.response_code(), ResponseCode::NoError);
        assert_eq!(zero_msg.answers().len(), 1);
        assert_eq!(
            zero_msg.answers()[0].data(),
            &RData::A(A(Ipv4Addr::UNSPECIFIED))
        );

        let nx_bytes = synthesize_blocked_response(&q_msg, &DnsBlockingMode::NxDomain);
        let nx_msg = Message::from_vec(&nx_bytes).unwrap();
        assert_eq!(nx_msg.response_code(), ResponseCode::NXDomain);

        let cache = DnsCache::new(64);
        let generation = cache.generation();
        cache.insert(generation, "example.com", RecordType::A.into(), zero_bytes.clone(), 60);
        let hit = cache
            .get("example.com", RecordType::A.into(), 0x1122)
            .unwrap();
        let hit_msg = Message::from_vec(&hit).unwrap();
        assert_eq!(hit_msg.id(), 0x1122);
        assert_eq!(cache.stats().hits, 1);
        cache.clear();
        cache.insert(generation, "example.com", RecordType::A.into(), zero_bytes, 60);
        assert_eq!(cache.stats().entries, 0, "discard late replies after network change");
    }
}
