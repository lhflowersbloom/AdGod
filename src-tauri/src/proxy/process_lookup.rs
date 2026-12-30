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

#[cfg(windows)]
mod native {
    use super::*;
    use std::mem::{offset_of, size_of};
    use windows::core::PWSTR;
    use windows::Win32::Foundation::{CloseHandle, ERROR_INSUFFICIENT_BUFFER};
    use windows::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID, MIB_TCPROW_OWNER_PID,
        MIB_TCPTABLE_OWNER_PID, MIB_TCP_STATE_ESTAB, MIB_TCP_STATE_FIN_WAIT1,
        MIB_TCP_STATE_FIN_WAIT2, TCP_TABLE_OWNER_PID_CONNECTIONS,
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
    }
}
