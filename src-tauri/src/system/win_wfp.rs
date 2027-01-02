use crate::config::models::AppSettings;
use serde::{Deserialize, Serialize};
use std::sync::{Arc, Mutex};

/// Desired state applied to AdGod's dynamic Windows Filtering Platform (WFP) session.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WfpDesiredState {
    pub block_quic: bool,
    pub block_dns_bypass: bool,
    pub blocked_app_paths: Vec<String>,
    #[serde(default)]
    pub permitted_app_paths: Vec<String>,
}

fn is_same_exe_path(a: &str, b: &str) -> bool {
    a.trim().eq_ignore_ascii_case(b.trim())
}

fn normalize_app_paths(paths: &mut Vec<String>) {
    paths.retain(|p| !p.trim().is_empty());
    for p in paths.iter_mut() {
        *p = p.trim().to_string();
    }
    paths.sort_by_key(|p| p.to_ascii_lowercase());
    paths.dedup_by(|a, b| a.eq_ignore_ascii_case(b));
}

/// Returns `true` when `host` points to the local machine (loopback or wildcard bind).
pub fn is_loopback_proxy_host(host: &str) -> bool {
    let clean = host
        .trim()
        .trim_end_matches('.')
        .trim_matches(['[', ']'])
        .to_ascii_lowercase();
    if clean == "localhost" {
        return true;
    }
    if let Ok(ip) = clean.parse::<std::net::IpAddr>() {
        let canonical = ip.to_canonical();
        return canonical.is_loopback() || canonical.is_unspecified();
    }
    false
}

/// Resolve executable paths of locally listening upstream proxy processes so WFP
/// never blocks the active upstream proxy's DNS or QUIC/Hysteria2 traffic.
pub fn resolve_upstream_proxy_exe_paths(cfg: &AppSettings) -> Vec<String> {
    let Some(target) = crate::proxy::outbound::resolve_active_target(cfg) else {
        return Vec::new();
    };
    if !is_loopback_proxy_host(&target.host) {
        return Vec::new();
    }
    let self_exe = std::env::current_exe()
        .ok()
        .map(|p| p.to_string_lossy().into_owned());
    let mut paths: Vec<String> = crate::proxy::process_lookup::lookup_tcp_listener_processes(target.port)
        .into_iter()
        .map(|info| info.exe_path)
        .filter(|p| {
            !p.trim().is_empty()
                && !self_exe
                    .as_deref()
                    .is_some_and(|me| is_same_exe_path(me, p))
        })
        .collect();
    normalize_app_paths(&mut paths);
    paths
}

impl WfpDesiredState {
    pub fn is_empty(&self) -> bool {
        !self.block_quic && !self.block_dns_bypass && self.blocked_app_paths.is_empty()
    }

    /// Build a safe WFP target state from application settings and live DNS listener state.
    ///
    /// Anti-lockout invariants:
    /// - All WFP filters are disabled when global protection is off.
    /// - DNS bypass blocking (UDP/TCP 53 & TCP 853) is only armed when AdGod is actively
    ///   taking over system DNS and bound to port 53.
    /// - AdGod's own executable path is never added to `blocked_app_paths`.
    pub fn from_settings(cfg: &AppSettings, dns_listening_port: Option<u16>) -> Self {
        if !cfg.protection_enabled {
            return Self::default();
        }
        let block_dns_bypass = cfg.network.wfp_block_dns_bypass
            && cfg.dns.enabled
            && cfg.dns.system_dns_port53
            && dns_listening_port == Some(53);
        let self_exe = std::env::current_exe()
            .ok()
            .map(|p| p.to_string_lossy().into_owned());
        let mut blocked_app_paths: Vec<String> = cfg
            .apps
            .iter()
            .filter(|a| a.block_outbound && !a.exe_path.trim().is_empty())
            .map(|a| a.exe_path.trim().to_string())
            .filter(|p| {
                !self_exe
                    .as_deref()
                    .is_some_and(|me| is_same_exe_path(me, p))
            })
            .collect();
        normalize_app_paths(&mut blocked_app_paths);
        Self {
            block_quic: cfg.network.wfp_block_quic,
            block_dns_bypass,
            blocked_app_paths,
            permitted_app_paths: Vec::new(),
        }
    }
}

/// Live observability snapshot exposed to the dashboard UI.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WfpStatus {
    pub active: bool,
    pub rule_count: usize,
    pub block_quic_active: bool,
    pub block_dns_bypass_active: bool,
    pub blocked_app_count: usize,
    #[serde(default)]
    pub exempted_proxy_paths: Vec<String>,
    pub last_error: Option<String>,
}

#[derive(Default)]
struct WfpInner {
    #[cfg(windows)]
    session: Option<win_impl::SendHandle>,
    applied: WfpDesiredState,
    status: WfpStatus,
}

/// Thread-safe RAII controller around a single dynamic WFP session.
///
/// Because the session uses `FWPM_SESSION_FLAG_DYNAMIC`, Windows BFE/WFP
/// automatically deletes the sublayer and all filters if `adgod.exe` exits,
/// crashes, or is force-terminated.
#[derive(Clone, Default)]
pub struct WfpController {
    inner: Arc<Mutex<WfpInner>>,
}

fn apply_sync_error_status(has_active_session: bool, prev: &WfpStatus, err: &str) -> WfpStatus {
    if has_active_session {
        WfpStatus {
            last_error: Some(format!("更新 WFP 策略失败，已保留上一份有效规则：{err}")),
            ..prev.clone()
        }
    } else {
        WfpStatus {
            active: false,
            rule_count: 0,
            block_quic_active: false,
            block_dns_bypass_active: false,
            blocked_app_count: 0,
            exempted_proxy_paths: Vec::new(),
            last_error: Some(err.to_string()),
        }
    }
}

impl WfpController {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn status(&self) -> WfpStatus {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .status
            .clone()
    }

    pub fn applied_blocked_paths(&self) -> Vec<String> {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .applied
            .blocked_app_paths
            .clone()
    }

    pub fn stop(&self) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        #[cfg(windows)]
        {
            inner.session.take();
        }
        inner.applied = WfpDesiredState::default();
        inner.status = WfpStatus::default();
    }

    pub fn sync(&self, mut desired: WfpDesiredState) -> Result<WfpStatus, String> {
        // Normalize & deduplicate app paths case-insensitively for idempotent comparisons.
        normalize_app_paths(&mut desired.blocked_app_paths);
        normalize_app_paths(&mut desired.permitted_app_paths);

        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if desired.is_empty() {
            #[cfg(windows)]
            {
                inner.session.take();
            }
            inner.applied = WfpDesiredState::default();
            inner.status = WfpStatus::default();
            return Ok(inner.status.clone());
        }

        #[cfg(windows)]
        {
            if inner.session.is_some() && inner.applied == desired {
                return Ok(inner.status.clone());
            }

            // Build and commit the replacement dynamic session (with a fresh sublayer GUID)
            // before dropping the previous one so failures preserve the last valid ruleset.
            match win_impl::apply_dynamic_session(&desired) {
                Ok((handle, rule_count, exempted_proxy_paths, blocked_app_count)) => {
                    let status = WfpStatus {
                        active: true,
                        rule_count,
                        block_quic_active: desired.block_quic,
                        block_dns_bypass_active: desired.block_dns_bypass,
                        blocked_app_count,
                        exempted_proxy_paths,
                        last_error: None,
                    };
                    let _old_session = inner.session.replace(handle);
                    inner.applied = desired;
                    inner.status = status.clone();
                    Ok(status)
                }
                Err(err) => {
                    let has_active_session = inner.session.is_some();
                    if !has_active_session {
                        inner.applied = WfpDesiredState::default();
                    }
                    inner.status =
                        apply_sync_error_status(has_active_session, &inner.status, &err);
                    Err(err)
                }
            }
        }

        #[cfg(not(windows))]
        {
            let err = "Windows WFP 内核级过滤仅支持 Windows 平台。".to_string();
            inner.applied = WfpDesiredState::default();
            inner.status = WfpStatus {
                last_error: Some(err.clone()),
                ..Default::default()
            };
            Err(err)
        }
    }
}

/// Convert an IPv4 CIDR block to host-byte-order `(addr, mask)` for `FWP_V4_ADDR_AND_MASK`.
pub(crate) fn ipv4_mask_from_cidr(octets: [u8; 4], prefix: u8) -> (u32, u32) {
    let raw = u32::from_be_bytes(octets);
    let mask = if prefix == 0 {
        0
    } else if prefix >= 32 {
        u32::MAX
    } else {
        u32::MAX << (32 - prefix)
    };
    (raw & mask, mask)
}

#[cfg(windows)]
mod win_impl {
    use super::{ipv4_mask_from_cidr, WfpDesiredState};
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;
    use windows::core::{GUID, PCWSTR, PWSTR};
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::NetworkManagement::WindowsFilteringPlatform::{
        FwpmEngineClose0, FwpmEngineOpen0, FwpmFilterAdd0, FwpmFreeMemory0,
        FwpmGetAppIdFromFileName0, FwpmSubLayerAdd0, FwpmTransactionAbort0,
        FwpmTransactionBegin0, FwpmTransactionCommit0, FWPM_ACTION0, FWPM_DISPLAY_DATA0,
        FWPM_FILTER0, FWPM_FILTER_CONDITION0, FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWPM_SESSION0, FWPM_SESSION_FLAG_DYNAMIC,
        FWPM_SUBLAYER0, FWP_ACTION_BLOCK, FWP_ACTION_PERMIT, FWP_BYTE_BLOB,
        FWP_BYTE_BLOB_TYPE, FWP_CONDITION_VALUE0, FWP_CONDITION_VALUE0_0,
        FWPM_CONDITION_ALE_APP_ID, FWPM_CONDITION_IP_PROTOCOL, FWPM_CONDITION_IP_REMOTE_ADDRESS,
        FWPM_CONDITION_IP_REMOTE_PORT, FWP_MATCH_EQUAL, FWP_UINT16, FWP_UINT8,
        FWP_V4_ADDR_AND_MASK, FWP_V4_ADDR_MASK, FWP_V6_ADDR_AND_MASK, FWP_V6_ADDR_MASK,
        FWP_VALUE0, FWP_VALUE0_0,
    };

    const RPC_C_AUTHN_DEFAULT: u32 = 0xFFFF_FFFF;
    const ERROR_ACCESS_DENIED: u32 = 5;
    const IPPROTO_TCP: u8 = 6;
    const IPPROTO_UDP: u8 = 17;

    const WEIGHT_PERMIT_GLOBAL: u8 = 12;
    const WEIGHT_PERMIT_LAN_QUIC: u8 = 10;
    const WEIGHT_BLOCK_APP: u8 = 8;
    const WEIGHT_BLOCK_PORT: u8 = 6;

    const LAN_V4_CIDRS: &[([u8; 4], u8)] = &[
        ([10, 0, 0, 0], 8),
        ([172, 16, 0, 0], 12),
        ([192, 168, 0, 0], 16),
        ([169, 254, 0, 0], 16),
    ];

    const LAN_V6_CIDRS: &[([u8; 16], u8)] = &[
        ([0xfc, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], 7),
        ([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], 10),
    ];

    const LOOPBACK_V4: ([u8; 4], u8) = ([127, 0, 0, 0], 8);
    const LOOPBACK_V6: ([u8; 16], u8) = ([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1], 128);

    pub(super) struct SendHandle(HANDLE);
    unsafe impl Send for SendHandle {}

    impl Drop for SendHandle {
        fn drop(&mut self) {
            if !self.0.is_invalid() {
                unsafe {
                    let _ = FwpmEngineClose0(self.0);
                }
            }
        }
    }

    struct WfpTransaction {
        engine: HANDLE,
        active: bool,
    }

    impl WfpTransaction {
        fn begin(engine: HANDLE) -> Result<Self, String> {
            let status = unsafe { FwpmTransactionBegin0(engine, 0) };
            check_status("FwpmTransactionBegin0", status)?;
            Ok(Self {
                engine,
                active: true,
            })
        }

        fn commit(mut self) -> Result<(), String> {
            let status = unsafe { FwpmTransactionCommit0(self.engine) };
            self.active = false;
            check_status("FwpmTransactionCommit0", status)
        }
    }

    impl Drop for WfpTransaction {
        fn drop(&mut self) {
            if self.active {
                unsafe {
                    let _ = FwpmTransactionAbort0(self.engine);
                }
            }
        }
    }

    struct AppIdBlob(*mut FWP_BYTE_BLOB);

    impl AppIdBlob {
        fn from_path(path: &Path) -> Result<Self, String> {
            let wide = to_wide_null(&path.to_string_lossy());
            let mut blob: *mut FWP_BYTE_BLOB = std::ptr::null_mut();
            let status = unsafe { FwpmGetAppIdFromFileName0(PCWSTR(wide.as_ptr()), &mut blob) };
            if status != 0 || blob.is_null() {
                return Err(format_wfp_error("FwpmGetAppIdFromFileName0", status));
            }
            Ok(Self(blob))
        }

        fn as_ptr(&self) -> *mut FWP_BYTE_BLOB {
            self.0
        }
    }

    impl Drop for AppIdBlob {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    let mut p = self.0 as *mut c_void;
                    FwpmFreeMemory0(&mut p);
                }
                self.0 = std::ptr::null_mut();
            }
        }
    }

    fn to_wide_null(s: &str) -> Vec<u16> {
        std::ffi::OsStr::new(s)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    fn format_wfp_error(op: &str, code: u32) -> String {
        if code == ERROR_ACCESS_DENIED {
            "启用 Windows WFP 内核级过滤需要管理员权限，请右键以管理员身份运行 AdGod。"
                .to_string()
        } else {
            format!("Windows WFP 调用失败（{op}: 0x{code:08x}）")
        }
    }

    fn check_status(op: &str, code: u32) -> Result<(), String> {
        if code == 0 {
            Ok(())
        } else {
            Err(format_wfp_error(op, code))
        }
    }

    fn cond_uint8(field_key: GUID, value: u8) -> FWPM_FILTER_CONDITION0 {
        FWPM_FILTER_CONDITION0 {
            fieldKey: field_key,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: FWP_UINT8,
                Anonymous: FWP_CONDITION_VALUE0_0 { uint8: value },
            },
        }
    }

    fn cond_uint16(field_key: GUID, value: u16) -> FWPM_FILTER_CONDITION0 {
        FWPM_FILTER_CONDITION0 {
            fieldKey: field_key,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: FWP_UINT16,
                Anonymous: FWP_CONDITION_VALUE0_0 { uint16: value },
            },
        }
    }

    fn cond_v4_cidr(addr_mask: *mut FWP_V4_ADDR_AND_MASK) -> FWPM_FILTER_CONDITION0 {
        FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: FWP_V4_ADDR_MASK,
                Anonymous: FWP_CONDITION_VALUE0_0 {
                    v4AddrMask: addr_mask,
                },
            },
        }
    }

    fn cond_v6_cidr(addr_mask: *mut FWP_V6_ADDR_AND_MASK) -> FWPM_FILTER_CONDITION0 {
        FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: FWP_V6_ADDR_MASK,
                Anonymous: FWP_CONDITION_VALUE0_0 {
                    v6AddrMask: addr_mask,
                },
            },
        }
    }

    fn cond_app_id(blob: *mut FWP_BYTE_BLOB) -> FWPM_FILTER_CONDITION0 {
        FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_ALE_APP_ID,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: FWP_BYTE_BLOB_TYPE,
                Anonymous: FWP_CONDITION_VALUE0_0 { byteBlob: blob },
            },
        }
    }

    fn add_filter(
        engine: HANDLE,
        sublayer_key: GUID,
        name: &str,
        layer_key: GUID,
        permit: bool,
        weight: u8,
        conditions: &mut [FWPM_FILTER_CONDITION0],
    ) -> Result<(), String> {
        let mut name_w = to_wide_null(name);
        let filter = FWPM_FILTER0 {
            filterKey: GUID::from_u128(uuid::Uuid::new_v4().as_u128()),
            displayData: FWPM_DISPLAY_DATA0 {
                name: PWSTR(name_w.as_mut_ptr()),
                description: PWSTR::null(),
            },
            layerKey: layer_key,
            subLayerKey: sublayer_key,
            weight: FWP_VALUE0 {
                r#type: FWP_UINT8,
                Anonymous: FWP_VALUE0_0 { uint8: weight },
            },
            numFilterConditions: conditions.len() as u32,
            filterCondition: if conditions.is_empty() {
                std::ptr::null_mut()
            } else {
                conditions.as_mut_ptr()
            },
            action: FWPM_ACTION0 {
                r#type: if permit {
                    FWP_ACTION_PERMIT
                } else {
                    FWP_ACTION_BLOCK
                },
                ..Default::default()
            },
            ..Default::default()
        };
        let status = unsafe { FwpmFilterAdd0(engine, &filter, None, None) };
        check_status("FwpmFilterAdd0", status)
    }

    pub(super) fn apply_dynamic_session(
        desired: &WfpDesiredState,
    ) -> Result<(SendHandle, usize, Vec<String>, usize), String> {
        let mut session_name = to_wide_null("AdGod Dynamic WFP Session");
        let session = FWPM_SESSION0 {
            displayData: FWPM_DISPLAY_DATA0 {
                name: PWSTR(session_name.as_mut_ptr()),
                description: PWSTR::null(),
            },
            flags: FWPM_SESSION_FLAG_DYNAMIC,
            ..Default::default()
        };

        let mut engine_handle = HANDLE::default();
        let status = unsafe {
            FwpmEngineOpen0(
                PCWSTR::null(),
                RPC_C_AUTHN_DEFAULT,
                None,
                Some(&session),
                &mut engine_handle,
            )
        };
        check_status("FwpmEngineOpen0", status)?;
        let handle = SendHandle(engine_handle);

        let txn = WfpTransaction::begin(handle.0)?;

        // Register dedicated AdGod sublayer with a fresh GUID per dynamic session
        // so replacement sessions can commit before the previous session is closed.
        let sublayer_key = GUID::from_u128(uuid::Uuid::new_v4().as_u128());
        let mut sublayer_name = to_wide_null("AdGod Network Guard");
        let mut sublayer_desc = to_wide_null("Dynamic WFP filters managed by AdGod Desktop");
        let sublayer = FWPM_SUBLAYER0 {
            subLayerKey: sublayer_key,
            displayData: FWPM_DISPLAY_DATA0 {
                name: PWSTR(sublayer_name.as_mut_ptr()),
                description: PWSTR(sublayer_desc.as_mut_ptr()),
            },
            weight: 0x7FFF,
            ..Default::default()
        };
        let status = unsafe { FwpmSubLayerAdd0(handle.0, &sublayer, None) };
        check_status("FwpmSubLayerAdd0", status)?;

        let mut count = 0usize;

        // 1. Always permit AdGod itself so upstream DoH/DoT/UDP DNS & HTTP(S) keep working.
        let self_exe = std::env::current_exe()
            .ok()
            .map(|p| p.to_string_lossy().into_owned());
        if let Some(ref exe_path) = self_exe {
            if let Ok(self_blob) = AppIdBlob::from_path(Path::new(exe_path)) {
                let mut conds = [cond_app_id(self_blob.as_ptr())];
                add_filter(
                    handle.0,
                    sublayer_key,
                    "AdGod Permit Self V4",
                    FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                    true,
                    WEIGHT_PERMIT_GLOBAL,
                    &mut conds,
                )?;
                add_filter(
                    handle.0,
                    sublayer_key,
                    "AdGod Permit Self V6",
                    FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                    true,
                    WEIGHT_PERMIT_GLOBAL,
                    &mut conds,
                )?;
                count += 2;
            }
        }

        // 1b. Permit detected/configured local upstream proxy processes (e.g. Clash/Mihomo/v2rayN)
        //     so DNS bypass and QUIC blocks never disrupt upstream proxy DNS or QUIC/Hysteria2 nodes.
        let mut applied_permitted_paths = Vec::new();
        for path in &desired.permitted_app_paths {
            let p = Path::new(path);
            if !p.exists() {
                continue;
            }
            if let Ok(blob) = AppIdBlob::from_path(p) {
                let mut conds = [cond_app_id(blob.as_ptr())];
                add_filter(
                    handle.0,
                    sublayer_key,
                    "AdGod Permit Upstream Proxy V4",
                    FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                    true,
                    WEIGHT_PERMIT_GLOBAL,
                    &mut conds,
                )?;
                add_filter(
                    handle.0,
                    sublayer_key,
                    "AdGod Permit Upstream Proxy V6",
                    FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                    true,
                    WEIGHT_PERMIT_GLOBAL,
                    &mut conds,
                )?;
                count += 2;
                applied_permitted_paths.push(path.clone());
            }
        }

        // 2. Always permit loopback (127.0.0.0/8 & ::1/128) so local proxy and DNS never lock out.
        {
            let (addr, mask) = ipv4_mask_from_cidr(LOOPBACK_V4.0, LOOPBACK_V4.1);
            let mut v4 = FWP_V4_ADDR_AND_MASK { addr, mask };
            let mut conds = [cond_v4_cidr(&mut v4)];
            add_filter(
                handle.0,
                sublayer_key,
                "AdGod Permit Loopback V4",
                FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                true,
                WEIGHT_PERMIT_GLOBAL,
                &mut conds,
            )?;
            let mut v6 = FWP_V6_ADDR_AND_MASK {
                addr: LOOPBACK_V6.0,
                prefixLength: LOOPBACK_V6.1,
            };
            let mut conds6 = [cond_v6_cidr(&mut v6)];
            add_filter(
                handle.0,
                sublayer_key,
                "AdGod Permit Loopback V6",
                FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                true,
                WEIGHT_PERMIT_GLOBAL,
                &mut conds6,
            )?;
            count += 2;
        }

        // 3. Block outbound QUIC (UDP 443) so browsers gracefully fall back to TCP/HTTP2 MITM.
        //    LAN / private ranges are explicitly permitted for UDP 443 only so LAN DNS (:53)
        //    is never inadvertently bypassed when `block_dns_bypass` is enabled.
        if desired.block_quic {
            for (octets, prefix) in LAN_V4_CIDRS {
                let (addr, mask) = ipv4_mask_from_cidr(*octets, *prefix);
                let mut v4 = FWP_V4_ADDR_AND_MASK { addr, mask };
                let mut conds = [
                    cond_uint8(FWPM_CONDITION_IP_PROTOCOL, IPPROTO_UDP),
                    cond_uint16(FWPM_CONDITION_IP_REMOTE_PORT, 443),
                    cond_v4_cidr(&mut v4),
                ];
                add_filter(
                    handle.0,
                    sublayer_key,
                    "AdGod Permit LAN QUIC V4",
                    FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                    true,
                    WEIGHT_PERMIT_LAN_QUIC,
                    &mut conds,
                )?;
                count += 1;
            }
            for (addr, prefix) in LAN_V6_CIDRS {
                let mut v6 = FWP_V6_ADDR_AND_MASK {
                    addr: *addr,
                    prefixLength: *prefix,
                };
                let mut conds = [
                    cond_uint8(FWPM_CONDITION_IP_PROTOCOL, IPPROTO_UDP),
                    cond_uint16(FWPM_CONDITION_IP_REMOTE_PORT, 443),
                    cond_v6_cidr(&mut v6),
                ];
                add_filter(
                    handle.0,
                    sublayer_key,
                    "AdGod Permit LAN QUIC V6",
                    FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                    true,
                    WEIGHT_PERMIT_LAN_QUIC,
                    &mut conds,
                )?;
                count += 1;
            }

            let mut quic_conds = [
                cond_uint8(FWPM_CONDITION_IP_PROTOCOL, IPPROTO_UDP),
                cond_uint16(FWPM_CONDITION_IP_REMOTE_PORT, 443),
            ];
            add_filter(
                handle.0,
                sublayer_key,
                "AdGod Block QUIC V4",
                FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                false,
                WEIGHT_BLOCK_PORT,
                &mut quic_conds,
            )?;
            add_filter(
                handle.0,
                sublayer_key,
                "AdGod Block QUIC V6",
                FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                false,
                WEIGHT_BLOCK_PORT,
                &mut quic_conds,
            )?;
            count += 2;
        }

        // 4. Block hardcoded outbound DNS (UDP/TCP 53, TCP 853) for non-AdGod processes.
        if desired.block_dns_bypass {
            for (name, proto, port) in [
                ("AdGod Block DNS Bypass UDP53", IPPROTO_UDP, 53u16),
                ("AdGod Block DNS Bypass TCP53", IPPROTO_TCP, 53u16),
                ("AdGod Block DNS Bypass DoT853", IPPROTO_TCP, 853u16),
            ] {
                let mut conds = [
                    cond_uint8(FWPM_CONDITION_IP_PROTOCOL, proto),
                    cond_uint16(FWPM_CONDITION_IP_REMOTE_PORT, port),
                ];
                add_filter(
                    handle.0,
                    sublayer_key,
                    &format!("{name} V4"),
                    FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                    false,
                    WEIGHT_BLOCK_PORT,
                    &mut conds,
                )?;
                add_filter(
                    handle.0,
                    sublayer_key,
                    &format!("{name} V6"),
                    FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                    false,
                    WEIGHT_BLOCK_PORT,
                    &mut conds,
                )?;
                count += 2;
            }
        }

        // 5. Optional per-application outbound block rules (App Firewall UI).
        let mut applied_blocked_count = 0usize;
        for path in &desired.blocked_app_paths {
            if self_exe
                .as_deref()
                .is_some_and(|me| super::is_same_exe_path(me, path))
            {
                continue;
            }
            if applied_permitted_paths
                .iter()
                .any(|perm| super::is_same_exe_path(perm, path))
            {
                continue;
            }
            let p = Path::new(path);
            if !p.exists() {
                continue;
            }
            if let Ok(blob) = AppIdBlob::from_path(p) {
                let mut conds = [cond_app_id(blob.as_ptr())];
                add_filter(
                    handle.0,
                    sublayer_key,
                    "AdGod Block App V4",
                    FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                    false,
                    WEIGHT_BLOCK_APP,
                    &mut conds,
                )?;
                add_filter(
                    handle.0,
                    sublayer_key,
                    "AdGod Block App V6",
                    FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                    false,
                    WEIGHT_BLOCK_APP,
                    &mut conds,
                )?;
                count += 2;
                applied_blocked_count += 1;
            }
        }

        txn.commit()?;
        Ok((handle, count, applied_permitted_paths, applied_blocked_count))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn desired_state_respects_protection_and_port53_guard() {
        let mut cfg = AppSettings::default();
        cfg.network.wfp_block_quic = true;
        cfg.network.wfp_block_dns_bypass = true;
        cfg.dns.enabled = true;
        cfg.dns.system_dns_port53 = true;

        // Global protection off -> all WFP rules disabled.
        cfg.protection_enabled = false;
        assert!(WfpDesiredState::from_settings(&cfg, Some(53)).is_empty());

        // Protection on, but DNS listener NOT on port 53 -> DNS bypass block stays off.
        cfg.protection_enabled = true;
        let state = WfpDesiredState::from_settings(&cfg, Some(5353));
        assert!(state.block_quic);
        assert!(!state.block_dns_bypass);

        // Protection on and DNS listener actually on port 53 -> both active.
        let state = WfpDesiredState::from_settings(&cfg, Some(53));
        assert!(state.block_quic);
        assert!(state.block_dns_bypass);

        // system_dns_port53 false -> DNS bypass block stays off even if listening on 53.
        cfg.dns.system_dns_port53 = false;
        assert!(!WfpDesiredState::from_settings(&cfg, Some(53)).block_dns_bypass);
    }

    #[test]
    fn ipv4_mask_from_cidr_encodes_host_order() {
        assert_eq!(ipv4_mask_from_cidr([127, 0, 0, 0], 8), (0x7f00_0000, 0xff00_0000));
        assert_eq!(
            ipv4_mask_from_cidr([192, 168, 1, 9], 16),
            (0xc0a8_0000, 0xffff_0000)
        );
        assert_eq!(ipv4_mask_from_cidr([172, 16, 0, 0], 12), (0xac10_0000, 0xfff0_0000));
        assert_eq!(ipv4_mask_from_cidr([10, 2, 3, 4], 32), (0x0a02_0304, 0xffff_ffff));
        assert_eq!(ipv4_mask_from_cidr([1, 2, 3, 4], 0), (0, 0));
    }

    #[test]
    fn legacy_network_settings_default_wfp_flags_false() {
        let legacy_json = r#"{"proxyHost":"127.0.0.1","proxyPort":18080,"manageSystemProxy":true}"#;
        let parsed: crate::config::models::NetworkSettings =
            serde_json::from_str(legacy_json).unwrap();
        assert!(!parsed.wfp_block_quic);
        assert!(!parsed.wfp_block_dns_bypass);
    }

    #[test]
    fn wfp_controller_empty_sync_is_idempotent_and_inactive() {
        let ctrl = WfpController::new();
        let st = ctrl.sync(WfpDesiredState::default()).unwrap();
        assert!(!st.active);
        assert_eq!(st.rule_count, 0);
        assert!(st.last_error.is_none());
        ctrl.stop();
        assert!(!ctrl.status().active);
    }

    #[test]
    fn from_settings_includes_blocked_apps_and_respects_protection_flag() {
        let mut cfg = AppSettings {
            protection_enabled: true,
            ..Default::default()
        };
        cfg.apps.push(crate::config::models::ManagedApp {
            exe_name: "telemetry.exe".into(),
            exe_path: r"C:\Apps\telemetry.exe".into(),
            display_name: "telemetry".into(),
            filter_traffic: true,
            filter_https: false,
            block_outbound: true,
            last_seen_ms: 0,
            requests_count: 0,
            blocked_count: 0,
            filtering_mode: None,
        });
        cfg.apps.push(crate::config::models::ManagedApp {
            exe_name: "browser.exe".into(),
            exe_path: r"C:\Apps\browser.exe".into(),
            display_name: "browser".into(),
            filter_traffic: true,
            filter_https: true,
            block_outbound: false,
            last_seen_ms: 0,
            requests_count: 0,
            blocked_count: 0,
            filtering_mode: None,
        });

        let state = WfpDesiredState::from_settings(&cfg, None);
        assert_eq!(state.blocked_app_paths, vec![r"C:\Apps\telemetry.exe"]);
        assert!(!state.is_empty());

        cfg.protection_enabled = false;
        assert!(WfpDesiredState::from_settings(&cfg, None).is_empty());
    }

    #[test]
    fn desired_state_is_empty_ignores_permitted_proxy_paths_only() {
        let state = WfpDesiredState {
            block_quic: false,
            block_dns_bypass: false,
            blocked_app_paths: Vec::new(),
            permitted_app_paths: vec![r"C:\Clash\mihomo.exe".into()],
        };
        assert!(state.is_empty());
    }

    #[test]
    fn legacy_managed_app_defaults_block_outbound_false() {
        let legacy = r#"{"exeName":"foo.exe","exePath":"C:\\foo.exe","displayName":"foo","filterTraffic":true,"filterHttps":false,"lastSeenMs":0,"requestsCount":1,"blockedCount":0}"#;
        let parsed: crate::config::models::ManagedApp = serde_json::from_str(legacy).unwrap();
        assert!(!parsed.block_outbound);
    }

    #[test]
    fn is_loopback_proxy_host_recognizes_local_addresses() {
        assert!(is_loopback_proxy_host("127.0.0.1"));
        assert!(is_loopback_proxy_host("127.0.0.2"));
        assert!(is_loopback_proxy_host("localhost"));
        assert!(is_loopback_proxy_host("LOCALHOST."));
        assert!(is_loopback_proxy_host("::1"));
        assert!(is_loopback_proxy_host("[::1]"));
        assert!(is_loopback_proxy_host("::ffff:127.0.0.1"));
        assert!(is_loopback_proxy_host("0.0.0.0"));
        assert!(!is_loopback_proxy_host("192.168.1.2"));
        assert!(!is_loopback_proxy_host("proxy.example.com"));
    }

    #[test]
    fn sync_error_status_preserves_previous_active_session() {
        let prev = WfpStatus {
            active: true,
            rule_count: 14,
            block_quic_active: true,
            block_dns_bypass_active: false,
            blocked_app_count: 1,
            exempted_proxy_paths: vec![r"C:\Clash\mihomo.exe".into()],
            last_error: None,
        };
        let degraded = apply_sync_error_status(true, &prev, "0x80320009");
        assert!(degraded.active);
        assert_eq!(degraded.rule_count, 14);
        assert!(degraded.block_quic_active);
        assert_eq!(degraded.blocked_app_count, 1);
        assert!(degraded
            .last_error
            .as_deref()
            .is_some_and(|m| m.contains("0x80320009") && m.contains("已保留")));

        let failed = apply_sync_error_status(false, &prev, "access denied");
        assert!(!failed.active);
        assert_eq!(failed.rule_count, 0);
        assert!(!failed.block_quic_active);
        assert_eq!(failed.last_error.as_deref(), Some("access denied"));
    }

    #[cfg(windows)]
    #[test]
    #[ignore = "Requires Administrator privileges to open a live Windows WFP session"]
    fn wfp_live_dynamic_session_smoke() {
        let ctrl = WfpController::new();
        let st = ctrl
            .sync(WfpDesiredState {
                block_quic: true,
                block_dns_bypass: false,
                blocked_app_paths: Vec::new(),
                permitted_app_paths: Vec::new(),
            })
            .expect("admin WFP smoke test failed");
        assert!(st.active);
        assert!(st.block_quic_active);
        assert!(st.rule_count >= 10);
        ctrl.stop();
        assert!(!ctrl.status().active);
    }
}
