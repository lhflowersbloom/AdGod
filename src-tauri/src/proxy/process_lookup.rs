use std::net::SocketAddr;
use std::sync::Arc;
use tokio::sync::Semaphore;

#[derive(Debug, Clone)]
pub struct ProcessInfo {
    pub exe_name: String,
    pub exe_path: String,
}

#[derive(Clone)]
pub struct ProcessLookup(Arc<Semaphore>);

impl Default for ProcessLookup {
    fn default() -> Self {
        Self::new()
    }
}

impl ProcessLookup {
    pub fn new() -> Self {
        Self(Arc::new(Semaphore::new(4)))
    }

    // Resolve once per accepted connection. A reused port must not inherit app policy.
    pub async fn lookup(&self, peer: SocketAddr, local: Option<SocketAddr>) -> ProcessInfo {
        #[cfg(windows)]
        if let Some(local) = local {
            let permit = self.0.clone().acquire_owned().await.unwrap();
            let result = tokio::task::spawn_blocking(move || {
                let _permit = permit;
                native::lookup(peer, local)
            })
            .await;
            if let Ok(Some(info)) = result {
                return info;
            }
        }
        #[cfg(not(windows))]
        let _ = (&self.0, peer, local);
        ProcessInfo {
            exe_name: "Unknown App".into(),
            exe_path: String::new(),
        }
    }
}

/// Resolve executable metadata for processes actively listening on a local TCP port
/// (loopback or wildcard bind), excluding the current AdGod process.
pub fn lookup_tcp_listener_processes(port: u16) -> Vec<ProcessInfo> {
    #[cfg(windows)]
    {
        if port == 0 {
            return Vec::new();
        }
        let self_pid = std::process::id();
        let mut seen_paths = std::collections::HashSet::new();
        let mut out = Vec::new();
        for pid in native::lookup_tcp_listener_pids(port) {
            if pid == self_pid {
                continue;
            }
            if let Some(info) = native::query_process_info(pid) {
                let key = info.exe_path.to_ascii_lowercase();
                if !key.is_empty() && seen_paths.insert(key) {
                    out.push(info);
                }
            }
        }
        out
    }
    #[cfg(not(windows))]
    {
        let _ = port;
        Vec::new()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BypassingAppInfo {
    pub exe_name: String,
    pub exe_path: String,
    pub active_connections: usize,
    pub sample_remotes: Vec<String>,
    pub uses_fake_ip_tun: bool,
}

/// Scan active outbound TCP connections (IPv4 + IPv6) bypassing loopback (AdGod's proxy),
/// excluding AdGod itself and any provided exempted upstream proxy executable paths.
pub fn scan_bypassing_tcp_apps(exempted_exe_paths: &[String]) -> Vec<BypassingAppInfo> {
    #[cfg(windows)]
    {
        native::scan_bypassing_tcp(exempted_exe_paths)
    }
    #[cfg(not(windows))]
    {
        let _ = exempted_exe_paths;
        Vec::new()
    }
}

/// Best-effort termination of existing IPv4 TCP connections owned by any of the
/// provided executable paths. Requires Administrator privileges on Windows.
/// Returns the number of TCP rows deleted via `SetTcpEntry`.
pub fn terminate_tcp_connections_for_exe_paths(exe_paths: &[String]) -> usize {
    #[cfg(windows)]
    {
        native::terminate_ipv4_tcp_for_exe_paths(exe_paths)
    }
    #[cfg(not(windows))]
    {
        let _ = exe_paths;
        0
    }
}

#[cfg(windows)]
mod native {
    use super::*;
    use std::collections::{HashMap, HashSet};
    use std::mem::{offset_of, size_of};
    use windows::core::PWSTR;
    use windows::Win32::Foundation::{CloseHandle, ERROR_INSUFFICIENT_BUFFER};
    use windows::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, SetTcpEntry, MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID,
        MIB_TCPROW_LH, MIB_TCPROW_LH_0, MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID,
        MIB_TCP_STATE_CLOSE_WAIT, MIB_TCP_STATE_CLOSING, MIB_TCP_STATE_DELETE_TCB,
        MIB_TCP_STATE_ESTAB, MIB_TCP_STATE_FIN_WAIT1, MIB_TCP_STATE_FIN_WAIT2,
        MIB_TCP_STATE_LAST_ACK, MIB_TCP_STATE_LISTEN, MIB_TCP_STATE_SYN_RCVD,
        MIB_TCP_STATE_SYN_SENT, TCP_TABLE_OWNER_PID_CONNECTIONS, TCP_TABLE_OWNER_PID_LISTENER,
    };
    use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6};
    use windows::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32,
        PROCESS_QUERY_LIMITED_INFORMATION,
    };

    fn fetch(mut read: impl FnMut(&mut [u32], &mut u32) -> u32) -> Option<Vec<u32>> {
        const LIMIT: u32 = 16 * 1024 * 1024;
        let mut words = vec![0; 1024];
        for _ in 0..4 {
            let capacity = u32::try_from(std::mem::size_of_val(words.as_slice())).ok()?;
            let mut bytes = capacity;
            let status = read(&mut words, &mut bytes);
            if status == 0 && (4..=capacity).contains(&bytes) && bytes % 4 == 0 {
                words.truncate(bytes as usize / 4);
                return Some(words);
            }
            if status != ERROR_INSUFFICIENT_BUFFER.0 || bytes <= capacity || bytes > LIMIT {
                return None;
            }
            words.resize((bytes + 4096).min(LIMIT).div_ceil(4) as usize, 0);
        }
        None
    }

    fn rows(words: &[u32], width: usize) -> Option<std::slice::ChunksExact<'_, u32>> {
        let (&count, data) = words.split_first()?;
        let len = (count as usize).checked_mul(width)?;
        Some(data.get(..len)?.chunks_exact(width))
    }

    fn owner(words: &[u32], peer: SocketAddr, local: SocketAddr) -> Option<u32> {
        let matches = |state, pid, src: u32, dst: u32| {
            [
                MIB_TCP_STATE_ESTAB,
                MIB_TCP_STATE_FIN_WAIT1,
                MIB_TCP_STATE_FIN_WAIT2,
            ]
            .iter()
            .any(|s| s.0 as u32 == state)
                && pid != 0
                && src as u16 == peer.port().to_be()
                && dst as u16 == local.port().to_be()
        };
        match (peer, local) {
            (SocketAddr::V4(a), SocketAddr::V4(b)) => {
                const {
                    assert!(offset_of!(MIB_TCPTABLE_OWNER_PID, table) == 4);
                }
                rows(words, size_of::<MIB_TCPROW_OWNER_PID>() / 4)?.find_map(|chunk| {
                    // SAFETY: one complete SDK row, composed solely of integer fields.
                    let r = unsafe {
                        chunk
                            .as_ptr()
                            .cast::<MIB_TCPROW_OWNER_PID>()
                            .read_unaligned()
                    };
                    (matches(r.dwState, r.dwOwningPid, r.dwLocalPort, r.dwRemotePort)
                        && r.dwLocalAddr.to_ne_bytes() == a.ip().octets()
                        && r.dwRemoteAddr.to_ne_bytes() == b.ip().octets())
                    .then_some(r.dwOwningPid)
                })
            }
            (SocketAddr::V6(a), SocketAddr::V6(b)) => {
                const {
                    assert!(offset_of!(MIB_TCP6TABLE_OWNER_PID, table) == 4);
                }
                rows(words, size_of::<MIB_TCP6ROW_OWNER_PID>() / 4)?.find_map(|chunk| {
                    // SAFETY: one complete SDK row, composed solely of integer fields.
                    let r = unsafe {
                        chunk
                            .as_ptr()
                            .cast::<MIB_TCP6ROW_OWNER_PID>()
                            .read_unaligned()
                    };
                    (matches(r.dwState, r.dwOwningPid, r.dwLocalPort, r.dwRemotePort)
                        && r.ucLocalAddr == a.ip().octets()
                        && r.ucRemoteAddr == b.ip().octets()
                        && u32::from_be(r.dwLocalScopeId) == a.scope_id()
                        && u32::from_be(r.dwRemoteScopeId) == b.scope_id())
                    .then_some(r.dwOwningPid)
                })
            }
            _ => None,
        }
    }

    pub(super) fn query_process_info(pid: u32) -> Option<ProcessInfo> {
        let mut path = vec![0u16; 32768];
        let mut len = path.len() as u32;
        unsafe {
            let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
            let result = QueryFullProcessImageNameW(
                handle,
                PROCESS_NAME_WIN32,
                PWSTR(path.as_mut_ptr()),
                &mut len,
            );
            let _ = CloseHandle(handle);
            result.ok()?;
        }
        let exe_path = String::from_utf16_lossy(path.get(..len as usize)?);
        let exe_name = std::path::Path::new(&exe_path)
            .file_name()?
            .to_string_lossy()
            .into_owned();
        Some(ProcessInfo { exe_name, exe_path })
    }

    fn listener_pids_v4(words: &[u32], port: u16) -> Vec<u32> {
        let port_be = port.to_be();
        let Some(iter) = rows(words, size_of::<MIB_TCPROW_OWNER_PID>() / 4) else {
            return Vec::new();
        };
        let mut pids = Vec::new();
        for chunk in iter {
            // SAFETY: one complete SDK row, composed solely of integer fields.
            let r = unsafe {
                chunk
                    .as_ptr()
                    .cast::<MIB_TCPROW_OWNER_PID>()
                    .read_unaligned()
            };
            if r.dwState == MIB_TCP_STATE_LISTEN.0 as u32
                && r.dwOwningPid != 0
                && (r.dwLocalPort as u16) == port_be
            {
                let ip = std::net::Ipv4Addr::from(r.dwLocalAddr.to_ne_bytes());
                if ip.is_loopback() || ip.is_unspecified() {
                    pids.push(r.dwOwningPid);
                }
            }
        }
        pids
    }

    fn listener_pids_v6(words: &[u32], port: u16) -> Vec<u32> {
        let port_be = port.to_be();
        let Some(iter) = rows(words, size_of::<MIB_TCP6ROW_OWNER_PID>() / 4) else {
            return Vec::new();
        };
        let mut pids = Vec::new();
        for chunk in iter {
            // SAFETY: one complete SDK row, composed solely of integer fields.
            let r = unsafe {
                chunk
                    .as_ptr()
                    .cast::<MIB_TCP6ROW_OWNER_PID>()
                    .read_unaligned()
            };
            if r.dwState == MIB_TCP_STATE_LISTEN.0 as u32
                && r.dwOwningPid != 0
                && (r.dwLocalPort as u16) == port_be
            {
                let ip = std::net::Ipv6Addr::from(r.ucLocalAddr).to_canonical();
                if ip.is_loopback() || ip.is_unspecified() {
                    pids.push(r.dwOwningPid);
                }
            }
        }
        pids
    }

    pub(super) fn lookup_tcp_listener_pids(port: u16) -> Vec<u32> {
        let mut pids = Vec::new();
        if let Some(words) = fetch(|buf, bytes| unsafe {
            GetExtendedTcpTable(
                Some(buf.as_mut_ptr().cast()),
                bytes,
                false,
                AF_INET.0.into(),
                TCP_TABLE_OWNER_PID_LISTENER,
                0,
            )
        }) {
            pids.extend(listener_pids_v4(&words, port));
        }
        if let Some(words) = fetch(|buf, bytes| unsafe {
            GetExtendedTcpTable(
                Some(buf.as_mut_ptr().cast()),
                bytes,
                false,
                AF_INET6.0.into(),
                TCP_TABLE_OWNER_PID_LISTENER,
                0,
            )
        }) {
            pids.extend(listener_pids_v6(&words, port));
        }
        pids.sort_unstable();
        pids.dedup();
        pids
    }

    pub(super) fn lookup(peer: SocketAddr, local: SocketAddr) -> Option<ProcessInfo> {
        let canonical = |addr: SocketAddr| match addr.ip().to_canonical() {
            std::net::IpAddr::V4(ip) => SocketAddr::from((ip, addr.port())),
            _ => addr,
        };
        let peer = canonical(peer);
        let local = canonical(local);
        if peer.is_ipv4() != local.is_ipv4() {
            return None;
        }
        let family = if peer.is_ipv4() { AF_INET } else { AF_INET6 };
        // SAFETY: fetch supplies a DWORD-aligned writable buffer and its byte capacity.
        let words = fetch(|buf, bytes| unsafe {
            GetExtendedTcpTable(
                Some(buf.as_mut_ptr().cast()),
                bytes,
                false,
                family.0.into(),
                TCP_TABLE_OWNER_PID_CONNECTIONS,
                0,
            )
        })?;
        let pid = owner(&words, peer, local)?;
        query_process_info(pid)
    }

    fn is_terminable_tcp_state(state: u32) -> bool {
        [
            MIB_TCP_STATE_ESTAB,
            MIB_TCP_STATE_SYN_SENT,
            MIB_TCP_STATE_SYN_RCVD,
            MIB_TCP_STATE_FIN_WAIT1,
            MIB_TCP_STATE_FIN_WAIT2,
            MIB_TCP_STATE_CLOSE_WAIT,
            MIB_TCP_STATE_CLOSING,
            MIB_TCP_STATE_LAST_ACK,
        ]
        .iter()
        .any(|s| s.0 as u32 == state)
    }

    fn collect_terminable_v4_rows(
        words: &[u32],
        self_pid: u32,
        target_paths: &HashSet<String>,
        pid_path_cache: &mut HashMap<u32, Option<String>>,
        mut resolve_exe: impl FnMut(u32) -> Option<String>,
    ) -> Vec<MIB_TCPROW_LH> {
        let Some(iter) = rows(words, size_of::<MIB_TCPROW_OWNER_PID>() / 4) else {
            return Vec::new();
        };
        let mut to_close = Vec::new();
        for chunk in iter {
            // SAFETY: one complete SDK row, composed solely of integer fields.
            let r = unsafe {
                chunk
                    .as_ptr()
                    .cast::<MIB_TCPROW_OWNER_PID>()
                    .read_unaligned()
            };
            if r.dwOwningPid == 0
                || r.dwOwningPid == self_pid
                || !is_terminable_tcp_state(r.dwState)
            {
                continue;
            }
            let exe_lower = pid_path_cache
                .entry(r.dwOwningPid)
                .or_insert_with(|| resolve_exe(r.dwOwningPid).map(|p| p.trim().to_ascii_lowercase()));
            if exe_lower
                .as_deref()
                .is_some_and(|p| target_paths.contains(p))
            {
                to_close.push(MIB_TCPROW_LH {
                    Anonymous: MIB_TCPROW_LH_0 {
                        dwState: MIB_TCP_STATE_DELETE_TCB.0 as u32,
                    },
                    dwLocalAddr: r.dwLocalAddr,
                    dwLocalPort: r.dwLocalPort,
                    dwRemoteAddr: r.dwRemoteAddr,
                    dwRemotePort: r.dwRemotePort,
                });
            }
        }
        to_close
    }

    pub(super) fn terminate_ipv4_tcp_for_exe_paths(exe_paths: &[String]) -> usize {
        let target_paths: HashSet<String> = exe_paths
            .iter()
            .map(|p| p.trim().to_ascii_lowercase())
            .filter(|p| !p.is_empty())
            .collect();
        if target_paths.is_empty() {
            return 0;
        }
        let Some(words) = fetch(|buf, bytes| unsafe {
            GetExtendedTcpTable(
                Some(buf.as_mut_ptr().cast()),
                bytes,
                false,
                AF_INET.0.into(),
                TCP_TABLE_OWNER_PID_CONNECTIONS,
                0,
            )
        }) else {
            return 0;
        };
        let self_pid = std::process::id();
        let mut cache = HashMap::new();
        let rows_to_close = collect_terminable_v4_rows(
            &words,
            self_pid,
            &target_paths,
            &mut cache,
            |pid| query_process_info(pid).map(|info| info.exe_path),
        );
        let mut closed = 0usize;
        for row in &rows_to_close {
            let status = unsafe { SetTcpEntry(row) };
            if status == 0 {
                closed += 1;
            }
        }
        closed
    }

    fn is_fake_ip_v4(ip: std::net::Ipv4Addr) -> bool {
        let octets = ip.octets();
        octets[0] == 198 && (octets[1] == 18 || octets[1] == 19)
    }

    fn collect_bypassing_v4_rows(
        words: &[u32],
        self_pid: u32,
        exempted: &HashSet<String>,
        pid_info_cache: &mut HashMap<u32, Option<ProcessInfo>>,
        mut resolve_info: impl FnMut(u32) -> Option<ProcessInfo>,
        out: &mut HashMap<String, BypassingAppInfo>,
    ) {
        let Some(iter) = rows(words, size_of::<MIB_TCPROW_OWNER_PID>() / 4) else {
            return;
        };
        for chunk in iter {
            // SAFETY: one complete SDK row, composed solely of integer fields.
            let r = unsafe {
                chunk
                    .as_ptr()
                    .cast::<MIB_TCPROW_OWNER_PID>()
                    .read_unaligned()
            };
            if r.dwOwningPid == 0
                || r.dwOwningPid == self_pid
                || (r.dwState != MIB_TCP_STATE_ESTAB.0 as u32
                    && r.dwState != MIB_TCP_STATE_SYN_SENT.0 as u32)
            {
                continue;
            }
            let remote_ip = std::net::Ipv4Addr::from(r.dwRemoteAddr.to_ne_bytes());
            if remote_ip.is_loopback() || remote_ip.is_unspecified() {
                continue;
            }
            let info_opt = pid_info_cache
                .entry(r.dwOwningPid)
                .or_insert_with(|| resolve_info(r.dwOwningPid));
            let Some(info) = info_opt.as_ref() else {
                continue;
            };
            let path_lower = info.exe_path.trim().to_ascii_lowercase();
            if !path_lower.is_empty() && exempted.contains(&path_lower) {
                continue;
            }
            let key = if !path_lower.is_empty() {
                path_lower
            } else {
                info.exe_name.to_ascii_lowercase()
            };
            let remote_port = u16::from_be(r.dwRemotePort as u16);
            let sample = format!("{remote_ip}:{remote_port}");
            let fake_ip = is_fake_ip_v4(remote_ip);
            let entry = out.entry(key).or_insert_with(|| BypassingAppInfo {
                exe_name: info.exe_name.clone(),
                exe_path: info.exe_path.clone(),
                active_connections: 0,
                sample_remotes: Vec::new(),
                uses_fake_ip_tun: false,
            });
            entry.active_connections += 1;
            if fake_ip {
                entry.uses_fake_ip_tun = true;
            }
            if entry.sample_remotes.len() < 3 && !entry.sample_remotes.contains(&sample) {
                entry.sample_remotes.push(sample);
            }
        }
    }

    fn collect_bypassing_v6_rows(
        words: &[u32],
        self_pid: u32,
        exempted: &HashSet<String>,
        pid_info_cache: &mut HashMap<u32, Option<ProcessInfo>>,
        mut resolve_info: impl FnMut(u32) -> Option<ProcessInfo>,
        out: &mut HashMap<String, BypassingAppInfo>,
    ) {
        let Some(iter) = rows(words, size_of::<MIB_TCP6ROW_OWNER_PID>() / 4) else {
            return;
        };
        for chunk in iter {
            // SAFETY: one complete SDK row, composed solely of integer fields.
            let r = unsafe {
                chunk
                    .as_ptr()
                    .cast::<MIB_TCP6ROW_OWNER_PID>()
                    .read_unaligned()
            };
            if r.dwOwningPid == 0
                || r.dwOwningPid == self_pid
                || (r.dwState != MIB_TCP_STATE_ESTAB.0 as u32
                    && r.dwState != MIB_TCP_STATE_SYN_SENT.0 as u32)
            {
                continue;
            }
            let remote_ip = std::net::Ipv6Addr::from(r.ucRemoteAddr).to_canonical();
            if remote_ip.is_loopback() || remote_ip.is_unspecified() {
                continue;
            }
            let info_opt = pid_info_cache
                .entry(r.dwOwningPid)
                .or_insert_with(|| resolve_info(r.dwOwningPid));
            let Some(info) = info_opt.as_ref() else {
                continue;
            };
            let path_lower = info.exe_path.trim().to_ascii_lowercase();
            if !path_lower.is_empty() && exempted.contains(&path_lower) {
                continue;
            }
            let key = if !path_lower.is_empty() {
                path_lower
            } else {
                info.exe_name.to_ascii_lowercase()
            };
            let remote_port = u16::from_be(r.dwRemotePort as u16);
            let sample = match remote_ip {
                std::net::IpAddr::V4(v4) => format!("{v4}:{remote_port}"),
                std::net::IpAddr::V6(v6) => format!("[{v6}]:{remote_port}"),
            };
            let fake_ip = matches!(remote_ip, std::net::IpAddr::V4(v4) if is_fake_ip_v4(v4));
            let entry = out.entry(key).or_insert_with(|| BypassingAppInfo {
                exe_name: info.exe_name.clone(),
                exe_path: info.exe_path.clone(),
                active_connections: 0,
                sample_remotes: Vec::new(),
                uses_fake_ip_tun: false,
            });
            entry.active_connections += 1;
            if fake_ip {
                entry.uses_fake_ip_tun = true;
            }
            if entry.sample_remotes.len() < 3 && !entry.sample_remotes.contains(&sample) {
                entry.sample_remotes.push(sample);
            }
        }
    }

    pub(super) fn scan_bypassing_tcp(exempted_exe_paths: &[String]) -> Vec<BypassingAppInfo> {
        let exempted: HashSet<String> = exempted_exe_paths
            .iter()
            .map(|p| p.trim().to_ascii_lowercase())
            .filter(|p| !p.is_empty())
            .collect();
        let self_pid = std::process::id();
        let mut cache: HashMap<u32, Option<ProcessInfo>> = HashMap::new();
        let mut grouped: HashMap<String, BypassingAppInfo> = HashMap::new();

        if let Some(words) = fetch(|buf, bytes| unsafe {
            GetExtendedTcpTable(
                Some(buf.as_mut_ptr().cast()),
                bytes,
                false,
                AF_INET.0.into(),
                TCP_TABLE_OWNER_PID_CONNECTIONS,
                0,
            )
        }) {
            collect_bypassing_v4_rows(
                &words,
                self_pid,
                &exempted,
                &mut cache,
                query_process_info,
                &mut grouped,
            );
        }
        if let Some(words) = fetch(|buf, bytes| unsafe {
            GetExtendedTcpTable(
                Some(buf.as_mut_ptr().cast()),
                bytes,
                false,
                AF_INET6.0.into(),
                TCP_TABLE_OWNER_PID_CONNECTIONS,
                0,
            )
        }) {
            collect_bypassing_v6_rows(
                &words,
                self_pid,
                &exempted,
                &mut cache,
                query_process_info,
                &mut grouped,
            );
        }

        let mut list: Vec<BypassingAppInfo> = grouped.into_values().collect();
        list.sort_by(|a, b| {
            b.active_connections
                .cmp(&a.active_connections)
                .then_with(|| a.exe_name.to_ascii_lowercase().cmp(&b.exe_name.to_ascii_lowercase()))
        });
        list.truncate(30);
        list
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn bounded_table_growth_and_truncation() {
            let mut calls = 0;
            let table = fetch(|_, size| {
                calls += 1;
                if calls == 1 {
                    *size = 8192;
                    return ERROR_INSUFFICIENT_BUFFER.0;
                }
                *size = 4;
                0
            })
            .unwrap();
            assert_eq!(calls, 2);
            assert_eq!(rows(&table, 6).unwrap().count(), 0);
            assert!(rows(&[], 6).is_none());
            assert!(rows(&[1, 0, 0], 6).is_none());
            assert!(rows(&[u32::MAX], 14).is_none());
            assert!(fetch(|_, size| {
                *size += 1;
                0
            })
            .is_none());
            let mut tries = 0;
            assert!(fetch(|_, size| {
                tries += 1;
                *size += 1;
                ERROR_INSUFFICIENT_BUFFER.0
            })
            .is_none());
            assert_eq!(tries, 4);
        }

        #[test]
        fn scoped_ipv6_owner_matches_network_order_and_direction() {
            let peer = "[fe80::1%12]:1234".parse().unwrap();
            let local = "[fe80::2%34]:4321".parse().unwrap();
            let mut words = [0u32; 15];
            words[0] = 1;
            words[1] = 0xfe800000u32.to_be();
            words[4] = 1u32.to_be();
            words[5] = 12u32.to_be();
            words[6] = 1234u16.to_be().into();
            words[7] = words[1];
            words[10] = 2u32.to_be();
            words[11] = 34u32.to_be();
            words[12] = 4321u16.to_be().into();
            words[13] = MIB_TCP_STATE_FIN_WAIT1.0 as u32;
            words[14] = 42;
            assert_eq!(owner(&words, peer, local), Some(42));
            assert_eq!(owner(&words, local, peer), None);
            words[5] = 0;
            assert_eq!(owner(&words, peer, local), None);
        }

        #[test]
        fn loopback_owner_requires_both_endpoints() {
            for addr in ["127.0.0.1:0", "[::1]:0"] {
                let listener = std::net::TcpListener::bind(addr).unwrap();
                let local = listener.local_addr().unwrap();
                let _client = std::net::TcpStream::connect(local).unwrap();
                let (_server, peer) = listener.accept().unwrap();
                let info = lookup(peer, local).unwrap();
                assert_eq!(
                    info.exe_name,
                    std::env::current_exe()
                        .unwrap()
                        .file_name()
                        .unwrap()
                        .to_string_lossy()
                );
                let mut wrong = local;
                wrong.set_port(0);
                assert!(lookup(peer, wrong).is_none());
            }
        }

        #[test]
        fn listener_row_matchers_filter_local_listen_entries() {
            let port = 7890u16;
            // MIB_TCPROW_OWNER_PID = 6 u32 words: state, localAddr, localPort, remoteAddr, remotePort, pid
            let mut v4_words = [0u32; 1 + 6 * 3];
            v4_words[0] = 3;
            // Row 0: 127.0.0.1:7890 LISTEN pid=111 (match)
            v4_words[1] = MIB_TCP_STATE_LISTEN.0 as u32;
            v4_words[2] = u32::from_ne_bytes([127, 0, 0, 1]);
            v4_words[3] = port.to_be().into();
            v4_words[6] = 111;
            // Row 1: 0.0.0.0:7890 LISTEN pid=222 (match)
            v4_words[7] = MIB_TCP_STATE_LISTEN.0 as u32;
            v4_words[8] = u32::from_ne_bytes([0, 0, 0, 0]);
            v4_words[9] = port.to_be().into();
            v4_words[12] = 222;
            // Row 2: 192.168.1.5:7890 LISTEN pid=333 (non-loopback, ignored)
            v4_words[13] = MIB_TCP_STATE_LISTEN.0 as u32;
            v4_words[14] = u32::from_ne_bytes([192, 168, 1, 5]);
            v4_words[15] = port.to_be().into();
            v4_words[18] = 333;
            assert_eq!(listener_pids_v4(&v4_words, port), vec![111, 222]);
            assert!(listener_pids_v4(&v4_words, 7891).is_empty());

            // Wrong state ignored
            v4_words[1] = MIB_TCP_STATE_ESTAB.0 as u32;
            assert_eq!(listener_pids_v4(&v4_words, port), vec![222]);

            // MIB_TCP6ROW_OWNER_PID = 14 u32 words:
            // [0..4] localAddr, [4] localScope, [5] localPort, [6..10] remoteAddr, [10] remoteScope, [11] remotePort, [12] state, [13] pid
            let mut v6_words = [0u32; 15];
            v6_words[0] = 1;
            v6_words[4] = 1u32.to_be(); // ::1
            v6_words[6] = port.to_be().into();
            v6_words[13] = MIB_TCP_STATE_LISTEN.0 as u32;
            v6_words[14] = 444;
            assert_eq!(listener_pids_v6(&v6_words, port), vec![444]);
            assert!(listener_pids_v6(&v6_words, 1234).is_empty());
        }

        #[test]
        fn live_loopback_listener_finds_current_process() {
            let self_pid = std::process::id();
            for addr in ["127.0.0.1:0", "[::1]:0"] {
                let listener = std::net::TcpListener::bind(addr).unwrap();
                let port = listener.local_addr().unwrap().port();
                let pids = lookup_tcp_listener_pids(port);
                assert!(
                    pids.contains(&self_pid),
                    "expected self pid {self_pid} in {pids:?} for {addr} (port {port})"
                );
            }
        }

        #[test]
        fn collect_terminable_v4_rows_skips_listen_and_self_pid() {
            let mut words = [0u32; 1 + 6 * 3];
            words[0] = 3;
            // Row 0: LISTEN pid=200 (must skip)
            words[1] = MIB_TCP_STATE_LISTEN.0 as u32;
            words[2] = u32::from_ne_bytes([127, 0, 0, 1]);
            words[3] = 8080u16.to_be().into();
            words[6] = 200;
            // Row 1: ESTAB self_pid=100 (must skip)
            words[7] = MIB_TCP_STATE_ESTAB.0 as u32;
            words[8] = u32::from_ne_bytes([10, 0, 0, 2]);
            words[9] = 50000u16.to_be().into();
            words[10] = u32::from_ne_bytes([1, 1, 1, 1]);
            words[11] = 443u16.to_be().into();
            words[12] = 100;
            // Row 2: ESTAB pid=200 target match (must collect)
            words[13] = MIB_TCP_STATE_ESTAB.0 as u32;
            words[14] = u32::from_ne_bytes([10, 0, 0, 2]);
            words[15] = 50001u16.to_be().into();
            words[16] = u32::from_ne_bytes([93, 184, 216, 34]);
            words[17] = 443u16.to_be().into();
            words[18] = 200;

            let mut targets = HashSet::new();
            targets.insert(r"c:\apps\blocked.exe".to_string());
            let mut cache = HashMap::new();
            let collected = collect_terminable_v4_rows(&words, 100, &targets, &mut cache, |pid| {
                if pid == 200 || pid == 100 {
                    Some(r"C:\Apps\Blocked.exe".to_string())
                } else {
                    None
                }
            });
            assert_eq!(collected.len(), 1);
            assert_eq!(collected[0].dwLocalPort, 50001u16.to_be() as u32);
            assert_eq!(
                unsafe { collected[0].Anonymous.dwState },
                MIB_TCP_STATE_DELETE_TCB.0 as u32
            );
        }

        #[test]
        fn collect_bypassing_v4_rows_excludes_loopback_self_and_exempted_and_flags_fake_ip() {
            let mut words = [0u32; 1 + 6 * 5];
            words[0] = 5;
            // Row 0: LISTEN pid=200 (skip)
            words[1] = MIB_TCP_STATE_LISTEN.0 as u32;
            words[2] = u32::from_ne_bytes([0, 0, 0, 0]);
            words[3] = 80u16.to_be().into();
            words[6] = 200;
            // Row 1: self_pid=100 (skip)
            words[7] = MIB_TCP_STATE_ESTAB.0 as u32;
            words[10] = u32::from_ne_bytes([1, 1, 1, 1]);
            words[11] = 443u16.to_be().into();
            words[12] = 100;
            // Row 2: loopback proxy 127.0.0.1:18080 pid=200 (skip)
            words[13] = MIB_TCP_STATE_ESTAB.0 as u32;
            words[16] = u32::from_ne_bytes([127, 0, 0, 1]);
            words[17] = 18080u16.to_be().into();
            words[18] = 200;
            // Row 3: exempted mihomo.exe pid=300 -> 8.8.8.8:443 (skip)
            words[19] = MIB_TCP_STATE_ESTAB.0 as u32;
            words[22] = u32::from_ne_bytes([8, 8, 8, 8]);
            words[23] = 443u16.to_be().into();
            words[24] = 300;
            // Row 4: bilibili.exe pid=400 -> 198.18.1.108:443 (include + Fake-IP)
            words[25] = MIB_TCP_STATE_ESTAB.0 as u32;
            words[28] = u32::from_ne_bytes([198, 18, 1, 108]);
            words[29] = 443u16.to_be().into();
            words[30] = 400;

            let mut exempted = HashSet::new();
            exempted.insert(r"c:\clash\mihomo.exe".to_string());
            let mut cache = HashMap::new();
            let mut grouped = HashMap::new();
            collect_bypassing_v4_rows(
                &words,
                100,
                &exempted,
                &mut cache,
                |pid| match pid {
                    200 => Some(ProcessInfo {
                        exe_name: "chrome.exe".into(),
                        exe_path: r"C:\Chrome\chrome.exe".into(),
                    }),
                    300 => Some(ProcessInfo {
                        exe_name: "mihomo.exe".into(),
                        exe_path: r"C:\Clash\mihomo.exe".into(),
                    }),
                    400 => Some(ProcessInfo {
                        exe_name: "bilibili.exe".into(),
                        exe_path: r"C:\Bilibili\bilibili.exe".into(),
                    }),
                    _ => None,
                },
                &mut grouped,
            );
            assert_eq!(grouped.len(), 1);
            let info = grouped.get(r"c:\bilibili\bilibili.exe").unwrap();
            assert_eq!(info.exe_name, "bilibili.exe");
            assert_eq!(info.active_connections, 1);
            assert!(info.uses_fake_ip_tun);
            assert_eq!(info.sample_remotes, vec!["198.18.1.108:443"]);
        }
    }
}
