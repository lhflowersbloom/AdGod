use crate::config::models::{AppSettings, DnsBlockingMode, DnsServerPreset};
use crate::dns::cache::{DnsCache, DnsCacheStats};
use crate::dns::filter::DnsFilterEngine;
use crate::dns::upstream::{build_dns_query, forward_query};
use crate::engine::company_db::lookup_company_owned;
use crate::telemetry::log_bus::{FilterLogEvent, LogBus, LogStatus};
use crate::telemetry::sqlite::{StatKind, StatsDb};
use arc_swap::ArcSwap;
use hickory_proto::op::{Message, MessageType, ResponseCode};
use hickory_proto::rr::rdata::{A, AAAA};
use hickory_proto::rr::{RData, Record, RecordType};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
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

type FlightKey = (u64, String, u16);
type FlightResult = Result<Vec<u8>, String>;
type Flights = Mutex<HashMap<FlightKey, watch::Sender<Option<FlightResult>>>>;

struct FlightGuard<'a> {
    flights: &'a Flights,
    key: FlightKey,
    sender: watch::Sender<Option<FlightResult>>,
}

impl Drop for FlightGuard<'_> {
    fn drop(&mut self) {
        // Only the owner removes its entry. Cancellation also closes the channel.
        let mut flights = self.flights.lock().unwrap_or_else(|e| e.into_inner());
        if flights
            .get(&self.key)
            .is_some_and(|s| s.same_channel(&self.sender))
        {
            flights.remove(&self.key);
        }
    }
}

#[derive(Clone)]
pub struct DnsService {
    filter: DnsFilterEngine,
    cache: DnsCache,
    settings: Arc<ArcSwap<AppSettings>>,
    log_bus: LogBus,
    stats_db: StatsDb,
    running: Arc<AsyncMutex<Option<RunningDns>>>,
    stop_token: Arc<RwLock<CancellationToken>>,
    request_slots: Arc<Semaphore>,
    flights: Arc<Flights>,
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
            settings: Arc::new(ArcSwap::from_pointee(settings.clone())),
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
        let prev = self.settings.swap(Arc::new(settings.clone()));
        let changed = prev.dns.selected_server_id != settings.dns.selected_server_id
            || prev.dns.servers != settings.dns.servers
            || prev.dns.cache_enabled != settings.dns.cache_enabled
            || prev.dns.enabled != settings.dns.enabled
            || prev.dns.system_dns_port53 != settings.dns.system_dns_port53
            || prev.dns.blocking_mode != settings.dns.blocking_mode
            || prev.outbound_proxy.fallback_to_direct != settings.outbound_proxy.fallback_to_direct
            || crate::proxy::outbound::active_internal_proxy_url(&prev)
                != crate::proxy::outbound::active_internal_proxy_url(settings);
        if changed {
            self.clear_cache();
        }
    }

    pub fn rule_count(&self) -> usize {
        self.filter.rule_count()
    }

    pub fn cache_stats(&self) -> DnsCacheStats {
        self.cache.stats()
    }

    pub fn clear_cache(&self) {
        // Generation separates new requests; existing waiters keep their sender.
        self.cache.clear();
    }

    pub fn is_domain_blocked(&self, domain: &str) -> Option<String> {
        let cfg = self.settings.load();
        if !cfg.protection_enabled || !cfg.dns.enabled {
            return None;
        }
        self.filter.check_domain(domain)
    }

    fn current_server(
        &self,
    ) -> Option<(
        DnsServerPreset,
        DnsBlockingMode,
        bool,
        bool,
        Option<String>,
        bool,
    )> {
        let cfg = self.settings.load();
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
            cfg.outbound_proxy.fallback_to_direct,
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
                                        let Ok(permit) = svc_udp.request_slots.clone().try_acquire_owned() else {
                                            continue;
                                        };
                                        let query = buf[..n].to_vec();
                                        let s = sock.clone();
                                        let svc = svc_udp.clone();
                                        let stop = tok_udp.clone();
                                        tokio::spawn(async move {
                                            let _permit = permit;
                                            stop.run_until_cancelled(async {
                                                if let Some(resp) = svc.handle_wire_query(&query, "DNS-UDP").await {
                                                    let _ = s.send_to(&resp, peer).await;
                                                }
                                            }).await;
                                        });
                                    }
                                    Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => continue,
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
                                let stop = tok_tcp.clone();
                                tokio::spawn(async move {
                                    let _permit = permit;
                                    stop.run_until_cancelled(svc.serve_tcp(&mut stream)).await;
                                });
                            } else {
                                tokio::time::sleep(Duration::from_millis(100)).await;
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

    async fn serve_tcp(&self, stream: &mut tokio::net::TcpStream) {
        let budget = Duration::from_secs(5);
        let frame = tokio::time::timeout(budget, async {
            let len = stream.read_u16().await? as usize;
            if !(12..=4096).contains(&len) {
                return Err(std::io::ErrorKind::InvalidData.into());
            }
            let mut query = vec![0; len];
            stream.read_exact(&mut query).await?;
            Ok::<_, std::io::Error>(query)
        })
        .await;
        let Ok(Ok(query)) = frame else { return };
        if let Some(response) = self.handle_wire_query(&query, "DNS-TCP").await {
            let _ = tokio::time::timeout(budget, async {
                stream.write_u16(response.len() as u16).await?;
                stream.write_all(&response).await
            })
            .await;
        }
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
        let (server, mode, cache_enabled, active, proxy_url, fallback) = self.current_server()?;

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

        // Only ordinary recursive IN queries fit the domain/type cache key.
        const RD_ONLY_SINGLE_QUESTION: &[u8] = &[1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        let cache_enabled = cache_enabled
            && query_wire.get(2..12) == Some(RD_ONLY_SINGLE_QUESTION)
            && query.query_class() == hickory_proto::rr::DNSClass::IN;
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
                forward_query(&server, query_wire, proxy_url.as_deref(), fallback)
                    .await
                    .map_err(|err| err.to_string()),
                query,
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

        let flight_key = (generation, domain.to_ascii_lowercase(), qtype_u16);
        let registration = {
            let mut flights = self.flights.lock().ok()?;
            if let Some(sender) = flights.get(&flight_key) {
                Some((sender.subscribe(), None))
            } else if flights.len() >= 512 {
                None
            } else {
                let (sender, receiver) = watch::channel(None);
                flights.insert(flight_key.clone(), sender.clone());
                Some((
                    receiver,
                    Some(FlightGuard {
                        flights: &self.flights,
                        key: flight_key,
                        sender,
                    }),
                ))
            }
        };
        let Some((mut receiver, leader)) = registration else {
            return self.finish_dns_response(
                forward_query(&server, query_wire, proxy_url.as_deref(), fallback)
                    .await
                    .map_err(|err| err.to_string()),
                query,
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

        if let Some(guard) = leader {
            // Recheck without counting another miss if a previous flight just completed.
            let (result, store) = match self.cache.peek(generation, &domain, qtype_u16, tx_id) {
                Some(hit) => (Ok(hit), false),
                None => (
                    forward_query(&server, query_wire, proxy_url.as_deref(), fallback).await,
                    true,
                ),
            };
            let response = self.finish_dns_response(
                result.clone(),
                query,
                &domain,
                qtype,
                &company,
                &category,
                &server,
                store,
                generation,
                start,
                proto_label,
                tx_id,
            );
            guard.sender.send_replace(Some(result));
            response
        } else {
            // A subscriber can join after publication but before the guard drops.
            let result = match tokio::time::timeout(
                Duration::from_secs(11),
                receiver.wait_for(Option::is_some),
            )
            .await
            {
                Ok(Ok(value)) => value.clone().expect("wait_for checked the result"),
                Ok(Err(_)) => Err("DNS upstream flight cancelled".into()),
                Err(_) => Err("DNS upstream flight timed out".into()),
            };
            self.finish_dns_response(
                result,
                query,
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
                let parsed = cache_enabled
                    .then(|| Message::from_vec(&resp_wire).ok())
                    .flatten();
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
                    self.cache
                        .insert(generation, domain, qtype.into(), resp_wire.clone(), ttl);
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

    #[allow(clippy::too_many_arguments)]
    async fn resolve_wire_singleflight(
        &self,
        host: &str,
        qtype: RecordType,
        query_wire: &[u8],
        server: &DnsServerPreset,
        cache_enabled: bool,
        generation: u64,
        proxy_url: Option<&str>,
        fallback: bool,
        timeout: Duration,
    ) -> Result<Vec<u8>, String> {
        let qtype_u16: u16 = qtype.into();
        let tx_id = 0x4242u16;
        if !cache_enabled {
            return tokio::time::timeout(
                timeout,
                forward_query(server, query_wire, proxy_url, fallback),
            )
            .await
            .map_err(|_| "DNS lookup timed out".to_string())?;
        }
        if let Some(cached) = self.cache.get(host, qtype_u16, tx_id) {
            return Ok(cached);
        }
        let flight_key = (generation, host.to_ascii_lowercase(), qtype_u16);
        let registration = {
            let mut flights = self
                .flights
                .lock()
                .map_err(|_| "DNS flights mutex poisoned".to_string())?;
            if let Some(sender) = flights.get(&flight_key) {
                Some((sender.subscribe(), None))
            } else if flights.len() >= 512 {
                None
            } else {
                let (sender, receiver) = watch::channel(None);
                flights.insert(flight_key.clone(), sender.clone());
                Some((
                    receiver,
                    Some(FlightGuard {
                        flights: &self.flights,
                        key: flight_key,
                        sender,
                    }),
                ))
            }
        };
        let Some((mut receiver, leader)) = registration else {
            return tokio::time::timeout(
                timeout,
                forward_query(server, query_wire, proxy_url, fallback),
            )
            .await
            .map_err(|_| "DNS lookup timed out".to_string())?;
        };

        if let Some(guard) = leader {
            let result = match self.cache.peek(generation, host, qtype_u16, tx_id) {
                Some(hit) => Ok(hit),
                None => {
                    let fresh = tokio::time::timeout(
                        timeout,
                        forward_query(server, query_wire, proxy_url, fallback),
                    )
                    .await
                    .map_err(|_| "DNS lookup timed out".to_string())
                    .and_then(|r| r);
                    if let Ok(ref w) = fresh {
                        if let Ok(m) = Message::from_vec(w) {
                            if !m.truncated()
                                && matches!(
                                    m.response_code(),
                                    ResponseCode::NoError | ResponseCode::NXDomain
                                )
                            {
                                let ttl = m.answers().iter().map(|r| r.ttl()).min().unwrap_or(60);
                                self.cache.insert(generation, host, qtype_u16, w.clone(), ttl);
                            }
                        }
                    }
                    fresh
                }
            };
            guard.sender.send_replace(Some(result.clone()));
            result
        } else {
            match tokio::time::timeout(timeout, receiver.wait_for(Option::is_some)).await {
                Ok(Ok(value)) => value.clone().expect("wait_for checked the result"),
                Ok(Err(_)) => Err("DNS upstream flight cancelled".into()),
                Err(_) => Err("DNS upstream flight timed out".into()),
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
        if let Some((server, _, cache_enabled, active, proxy_url, fallback)) = self.current_server()
        {
            if active {
                let timeout = Duration::from_millis(1500);
                let a_query = build_dns_query(host, RecordType::A, 0x4242);
                let aaaa_query = build_dns_query(host, RecordType::AAAA, 0x4242);
                let (a_res, aaaa_res) = tokio::join!(
                    async {
                        match a_query {
                            Ok(q) => {
                                self.resolve_wire_singleflight(
                                    host,
                                    RecordType::A,
                                    &q,
                                    &server,
                                    cache_enabled,
                                    generation,
                                    proxy_url.as_deref(),
                                    fallback,
                                    timeout,
                                )
                                .await
                                .ok()
                            }
                            Err(_) => None,
                        }
                    },
                    async {
                        match aaaa_query {
                            Ok(q) => {
                                self.resolve_wire_singleflight(
                                    host,
                                    RecordType::AAAA,
                                    &q,
                                    &server,
                                    cache_enabled,
                                    generation,
                                    proxy_url.as_deref(),
                                    fallback,
                                    timeout,
                                )
                                .await
                                .ok()
                            }
                            Err(_) => None,
                        }
                    }
                );

                let mut ips = Vec::new();
                for wire in [a_res, aaaa_res].into_iter().flatten() {
                    if let Ok(msg) = Message::from_vec(&wire) {
                        for rec in msg.answers() {
                            match rec.data() {
                                RData::A(ip) => ips.push(IpAddr::V4(ip.0)),
                                RData::AAAA(ip) => ips.push(IpAddr::V6(ip.0)),
                                _ => {}
                            }
                        }
                    }
                }
                if !ips.is_empty() {
                    return Ok(ips);
                }
                if proxy_url.is_some()
                    && !fallback
                    && server.protocol == crate::config::models::DnsProtocol::Doh
                {
                    return Err("Proxied DoH lookup failed; direct fallback disabled".into());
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

    async fn fixture() -> (DnsService, UdpSocket) {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut cfg = AppSettings { protection_enabled: false, ..Default::default() };
        cfg.dns.cache_enabled = true;
        cfg.dns.servers.truncate(1);
        let server = &mut cfg.dns.servers[0];
        server.protocol = crate::config::models::DnsProtocol::Udp;
        server.endpoint = socket.local_addr().unwrap().to_string();
        cfg.dns.selected_server_id = server.id.clone();
        cfg.dns.dns_filters.clear();
        let db = StatsDb::open(Path::new(":memory:")).unwrap();
        (
            DnsService::new(&cfg, Path::new("."), LogBus::new(), db),
            socket,
        )
    }

    async fn ask(svc: &DnsService, id: u16) -> Message {
        let name = if id.is_multiple_of(2) {
            "Hot.Example."
        } else {
            "hot.example"
        };
        let q = build_a_query(name, id).unwrap();
        let wire = svc.handle_wire_query(&q, "DNS-UDP").await.unwrap();
        let msg = Message::from_vec(&wire).unwrap();
        assert_eq!(msg.id(), id);
        msg
    }

    async fn receive(socket: &UdpSocket) -> (Message, SocketAddr) {
        let mut buf = [0; 512];
        let (n, peer) = tokio::time::timeout(Duration::from_secs(2), socket.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        (Message::from_vec(&buf[..n]).unwrap(), peer)
    }

    async fn reply(socket: &UdpSocket, (mut msg, peer): (Message, SocketAddr), code: ResponseCode) {
        msg.set_message_type(MessageType::Response)
            .set_response_code(code);
        socket.send_to(&msg.to_vec().unwrap(), peer).await.unwrap();
    }

    #[tokio::test]
    async fn tcp_partial_frame_stops_on_cancel_or_eof() {
        let (svc, _) = fixture().await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        for cancel in [true, false] {
            let mut client = tokio::net::TcpStream::connect(listener.local_addr().unwrap())
                .await
                .unwrap();
            let (mut stream, _) = listener.accept().await.unwrap();
            client.write_all(&[0, 32, 1]).await.unwrap();
            let token = CancellationToken::new();
            let mut task = Box::pin(token.run_until_cancelled(svc.serve_tcp(&mut stream)));
            assert!(futures_util::poll!(&mut task).is_pending());
            if cancel {
                token.cancel();
            } else {
                client.shutdown().await.unwrap();
            }
            let result = tokio::time::timeout(Duration::from_secs(1), task)
                .await
                .unwrap();
            assert_eq!(result.is_none(), cancel);
        }
    }

    #[tokio::test]
    async fn singleflight_100_ids_one_datagram() {
        let (svc, socket) = fixture().await;
        run_burst(&svc, &socket).await;
    }

    #[tokio::test]
    #[ignore = "offline UDP benchmark"]
    async fn perf_dns_bursts() {
        let (svc, socket) = fixture().await;
        let mut times = Vec::new();
        for _ in 0..100 {
            svc.clear_cache();
            times.push(run_burst(&svc, &socket).await);
        }
        times.sort_unstable();
        eprintln!("100 x 100 queries: batch p50={:?} p99={:?}", times[49], times[98]);
    }

    async fn run_burst(svc: &DnsService, socket: &UdpSocket) -> Duration {
        let start = Instant::now();
        let mut queries = Box::pin(futures_util::future::join_all(
            (1..=100).map(|id| ask(svc, id)),
        ));
        let packet = tokio::select! {
            packet = receive(socket) => packet,
            _ = &mut queries => panic!("completed before mock response"),
        };
        assert_eq!(svc.cache_stats().misses, 100);
        let (msg, peer) = &packet;
        socket.send_to(&[0; 3], *peer).await.unwrap();
        socket.send_to(&msg.to_vec().unwrap(), *peer).await.unwrap();
        let mut wrong = msg.clone();
        wrong.set_id(999);
        reply(socket, (wrong, *peer), ResponseCode::ServFail).await;
        reply(socket, packet, ResponseCode::NoError).await;
        let answers = tokio::time::timeout(Duration::from_secs(2), queries)
            .await
            .unwrap();
        assert!(answers
            .iter()
            .all(|m| m.response_code() == ResponseCode::NoError));
        assert_eq!(ask(svc, 101).await.response_code(), ResponseCode::NoError);
        assert_eq!(svc.cache_stats().hits, 1);
        assert_eq!(
            socket.try_recv_from(&mut [0; 512]).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        assert!(svc.flights.lock().unwrap().is_empty());
        start.elapsed()
    }

    #[tokio::test]
    async fn singleflight_clear_preserves_waiters_and_new_cache() {
        let (svc, socket) = fixture().await;
        let mut old = Box::pin(ask(&svc, 1));
        let first = tokio::select! { p = receive(&socket) => p, _ = &mut old => panic!() };
        let mut waiter = Box::pin(ask(&svc, 2));
        assert!(futures_util::poll!(&mut waiter).is_pending());
        svc.clear_cache();
        let mut new = Box::pin(ask(&svc, 3));
        let second = tokio::select! { p = receive(&socket) => p, _ = &mut new => panic!() };
        reply(&socket, second, ResponseCode::NoError).await;
        assert_eq!(new.await.response_code(), ResponseCode::NoError);
        reply(&socket, first, ResponseCode::NXDomain).await;
        assert_eq!(old.await.response_code(), ResponseCode::NXDomain);
        assert_eq!(waiter.await.response_code(), ResponseCode::NXDomain);
        assert_eq!(ask(&svc, 4).await.response_code(), ResponseCode::NoError);
    }

    #[tokio::test]
    async fn singleflight_cancel_and_servfail_allow_retry() {
        let (svc, socket) = fixture().await;
        let mut leader = Box::pin(ask(&svc, 1));
        tokio::select! { _ = receive(&socket) => (), _ = &mut leader => panic!() }
        let mut waiter = Box::pin(ask(&svc, 2));
        assert!(futures_util::poll!(&mut waiter).is_pending());
        drop(leader);
        assert!(svc.flights.lock().unwrap().is_empty());
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), waiter)
                .await
                .unwrap()
                .response_code(),
            ResponseCode::ServFail
        );
        for code in [ResponseCode::ServFail, ResponseCode::NoError] {
            let (msg, ()) = tokio::join!(ask(&svc, 3), async {
                reply(&socket, receive(&socket).await, code).await
            });
            assert_eq!(msg.response_code(), code);
        }
    }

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
        cache.insert(
            generation,
            "example.com",
            RecordType::A.into(),
            zero_bytes.clone(),
            60,
        );
        let hit = cache
            .get("example.com", RecordType::A.into(), 0x1122)
            .unwrap();
        let hit_msg = Message::from_vec(&hit).unwrap();
        assert_eq!(hit_msg.id(), 0x1122);
        assert_eq!(cache.stats().hits, 1);
        cache.clear();
        cache.insert(
            generation,
            "example.com",
            RecordType::A.into(),
            zero_bytes,
            60,
        );
        assert_eq!(
            cache.stats().entries,
            0,
            "discard late replies after network change"
        );
    }

    #[tokio::test]
    async fn resolve_ip_supports_aaaa_and_coalesces_concurrent_lookups() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let (svc, socket) = fixture().await;
        svc.settings.rcu(|cur| {
            let mut next = cur.as_ref().clone();
            next.protection_enabled = true;
            Arc::new(next)
        });
        let a_count = Arc::new(AtomicUsize::new(0));
        let aaaa_count = Arc::new(AtomicUsize::new(0));
        let a_cnt = a_count.clone();
        let aaaa_cnt = aaaa_count.clone();

        let mock = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            loop {
                let Ok((n, peer)) = socket.recv_from(&mut buf).await else { break };
                let req = Message::from_vec(&buf[..n]).unwrap();
                let q = req.queries()[0].clone();
                // Small delay so all 20 concurrent resolve_ip calls overlap on singleflight.
                tokio::time::sleep(Duration::from_millis(25)).await;
                let mut resp = Message::new();
                resp.set_id(req.id());
                resp.set_message_type(MessageType::Response);
                resp.set_response_code(ResponseCode::NoError);
                resp.add_query(q.clone());
                match q.query_type() {
                    RecordType::A => {
                        a_cnt.fetch_add(1, Ordering::Relaxed);
                    }
                    RecordType::AAAA => {
                        aaaa_cnt.fetch_add(1, Ordering::Relaxed);
                        resp.add_answer(Record::from_rdata(
                            q.name().clone(),
                            60,
                            RData::AAAA(AAAA(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1))),
                        ));
                    }
                    _ => {}
                }
                let _ = socket.send_to(&resp.to_vec().unwrap(), peer).await;
            }
        });

        let expected = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1));
        let results = futures_util::future::join_all(
            (0..20).map(|_| svc.resolve_ip("ipv6only.example")),
        )
        .await;
        for res in results {
            assert_eq!(res.unwrap(), vec![expected]);
        }
        assert_eq!(a_count.load(Ordering::Relaxed), 1);
        assert_eq!(aaaa_count.load(Ordering::Relaxed), 1);

        mock.abort();
        let _ = mock.await;
    }
}
