use lru::LruCache;
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, IsCa, KeyIdMethod, KeyPair, KeyUsagePurpose, SanType,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::ServerConfig;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::net::IpAddr;
use std::num::NonZeroUsize;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use time::{Duration, OffsetDateTime};

#[cfg(target_os = "windows")]
fn protect_private_key(raw: &[u8]) -> Result<Vec<u8>, String> {
    use windows::Win32::Foundation::{LocalFree, HLOCAL};
    use windows::Win32::Security::Cryptography::{CryptProtectData, CRYPT_INTEGER_BLOB};
    let input = CRYPT_INTEGER_BLOB {
        cbData: raw.len() as u32,
        pbData: raw.as_ptr() as *mut u8,
    };
    let mut output = CRYPT_INTEGER_BLOB::default();
    unsafe {
        CryptProtectData(
            &input,
            windows::core::PCWSTR::null(),
            None,
            None,
            None,
            0,
            &mut output,
        )
        .map_err(|e| format!("保护 CA 私钥失败: {e}"))?;
        let result = std::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec();
        let _ = LocalFree(Some(HLOCAL(output.pbData as *mut _)));
        Ok(result)
    }
}

#[cfg(target_os = "windows")]
fn unprotect_private_key(raw: &[u8]) -> Result<Vec<u8>, String> {
    use windows::Win32::Foundation::{LocalFree, HLOCAL};
    use windows::Win32::Security::Cryptography::{CryptUnprotectData, CRYPT_INTEGER_BLOB};
    let input = CRYPT_INTEGER_BLOB {
        cbData: raw.len() as u32,
        pbData: raw.as_ptr() as *mut u8,
    };
    let mut output = CRYPT_INTEGER_BLOB::default();
    unsafe {
        CryptUnprotectData(&input, None, None, None, None, 0, &mut output)
            .map_err(|e| format!("解密 CA 私钥失败: {e}"))?;
        let result = std::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec();
        let _ = LocalFree(Some(HLOCAL(output.pbData as *mut _)));
        Ok(result)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CertStatus {
    pub exists: bool,
    pub installed: bool,
    pub firefox_roots_enabled: bool,
    pub common_name: String,
    pub cert_path: String,
    pub fingerprint: String,
}

struct CaMaterial {
    cert_pem: String,
    cert_der: Vec<u8>,
    issuer_cert: Certificate,
    issuer_key: KeyPair,
}

struct LeafFlight {
    state: Mutex<Option<Result<Arc<ServerConfig>, String>>>,
    cv: Condvar,
}

struct LeafFlightGuard<'a> {
    inflight: &'a Mutex<HashMap<String, Arc<LeafFlight>>>,
    key: String,
    flight: Arc<LeafFlight>,
    completed: bool,
}

impl Drop for LeafFlightGuard<'_> {
    fn drop(&mut self) {
        if !self.completed {
            let mut slot = self.flight.state.lock().unwrap_or_else(|e| e.into_inner());
            if slot.is_none() {
                *slot = Some(Err("Leaf certificate minting cancelled".into()));
                self.flight.cv.notify_all();
            }
        }
        let mut map = self.inflight.lock().unwrap_or_else(|e| e.into_inner());
        if map
            .get(&self.key)
            .is_some_and(|existing| Arc::ptr_eq(existing, &self.flight))
        {
            map.remove(&self.key);
        }
    }
}

#[derive(Clone)]
pub struct CertificateAuthority {
    material: Arc<Mutex<CaMaterial>>,
    leaf_cache: Arc<Mutex<LruCache<String, Arc<ServerConfig>>>>,
    inflight: Arc<Mutex<HashMap<String, Arc<LeafFlight>>>>,
    generation: Arc<AtomicU64>,
    installed_flag: Arc<AtomicBool>,
    cert_path: Arc<String>,
    key_path: Arc<String>,
}

impl CertificateAuthority {
    pub fn load_or_create(data_dir: &Path) -> Result<Self, String> {
        let certs_dir = data_dir.join("certs");
        fs::create_dir_all(&certs_dir).map_err(|e| e.to_string())?;
        let cert_path = certs_dir.join("adgod-ca.crt");
        let key_path = certs_dir.join("adgod-ca.key");

        let material = if cert_path.exists() && key_path.exists() {
            match Self::load_from_disk(&cert_path, &key_path) {
                Ok(m) => m,
                Err(e) => {
                    tracing::warn!("Failed to load existing CA ({e}); regenerating");
                    Self::generate_and_save(&cert_path, &key_path)?
                }
            }
        } else {
            Self::generate_and_save(&cert_path, &key_path)?
        };

        let installed = crate::system::win_cert::is_ca_installed(&material.cert_der);

        Ok(Self {
            material: Arc::new(Mutex::new(material)),
            leaf_cache: Arc::new(Mutex::new(LruCache::new(NonZeroUsize::new(1024).unwrap()))),
            inflight: Arc::new(Mutex::new(HashMap::new())),
            generation: Arc::new(AtomicU64::new(0)),
            installed_flag: Arc::new(AtomicBool::new(installed)),
            cert_path: Arc::new(cert_path.to_string_lossy().to_string()),
            key_path: Arc::new(key_path.to_string_lossy().to_string()),
        })
    }

    fn build_ca_params() -> CertificateParams {
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_identifier_method = KeyIdMethod::Sha256;
        let ca_id = &uuid::Uuid::new_v4().simple().to_string()[..8];
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, format!("AdGod Personal Root CA ({ca_id})"));
        dn.push(DnType::OrganizationName, "AdGod Security");
        dn.push(DnType::CountryName, "US");
        params.distinguished_name = dn;
        params.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::CrlSign,
            KeyUsagePurpose::DigitalSignature,
        ];
        let now = OffsetDateTime::now_utc();
        params.not_before = now - Duration::days(1);
        params.not_after = now + Duration::days(3650);
        params
    }

    fn generate_and_save(cert_path: &Path, key_path: &Path) -> Result<CaMaterial, String> {
        let params = Self::build_ca_params();
        let key_pair = KeyPair::generate().map_err(|e| format!("CA keygen failed: {e}"))?;
        let cert = params
            .self_signed(&key_pair)
            .map_err(|e| format!("CA self-sign failed: {e}"))?;
        let cert_pem = cert.pem();
        let key_pem = key_pair.serialize_pem();
        let cert_der = cert.der().to_vec();

        #[cfg(target_os = "windows")]
        let key_bytes = protect_private_key(key_pem.as_bytes())?;
        #[cfg(not(target_os = "windows"))]
        let key_bytes = key_pem.as_bytes().to_vec();
        fs::write(cert_path, &cert_pem).map_err(|e| e.to_string())?;
        fs::write(key_path, key_bytes).map_err(|e| e.to_string())?;

        Ok(CaMaterial {
            cert_pem,
            cert_der,
            issuer_cert: cert,
            issuer_key: key_pair,
        })
    }

    fn load_from_disk(cert_path: &Path, key_path: &Path) -> Result<CaMaterial, String> {
        let cert_pem = fs::read_to_string(cert_path).map_err(|e| e.to_string())?;
        let key_bytes = fs::read(key_path).map_err(|e| e.to_string())?;
        #[cfg(target_os = "windows")]
        let key_pem = match String::from_utf8(unprotect_private_key(&key_bytes).unwrap_or_default())
        {
            Ok(value) if !value.is_empty() => value,
            _ => {
                // Migrate an existing pre-DPAPI installation on first use.
                let legacy =
                    String::from_utf8(key_bytes).map_err(|_| "CA 私钥格式无效".to_string())?;
                let protected = protect_private_key(legacy.as_bytes())?;
                fs::write(key_path, protected).map_err(|e| e.to_string())?;
                legacy
            }
        };
        #[cfg(not(target_os = "windows"))]
        let key_pem = String::from_utf8(key_bytes).map_err(|_| "CA 私钥格式无效".to_string())?;
        let issuer_key = KeyPair::from_pem(&key_pem).map_err(|e| format!("Key parse err: {e}"))?;
        let mut params = CertificateParams::from_ca_cert_pem(&cert_pem)
            .map_err(|e| format!("CA parse err: {e}"))?;
        params.key_identifier_method = KeyIdMethod::Sha256;
        let issuer_cert = params
            .self_signed(&issuer_key)
            .map_err(|e| format!("CA reconstruct err: {e}"))?;

        let mut reader = std::io::Cursor::new(cert_pem.as_bytes());
        let cert_der = rustls_pemfile::certs(&mut reader)
            .next()
            .ok_or_else(|| "No certificate in PEM".to_string())?
            .map_err(|e| e.to_string())?
            .to_vec();

        Ok(CaMaterial {
            cert_pem,
            cert_der,
            issuer_cert,
            issuer_key,
        })
    }

    pub fn is_installed(&self) -> bool {
        self.installed_flag.load(Ordering::Relaxed)
    }

    pub fn refresh_installed(&self) -> bool {
        let der = self.cert_der();
        let installed = crate::system::win_cert::is_ca_installed(&der);
        self.installed_flag.store(installed, Ordering::Relaxed);
        installed
    }

    #[doc(hidden)]
    pub fn set_installed_for_test(&self, val: bool) {
        self.installed_flag.store(val, Ordering::Relaxed);
    }

    pub fn cert_der(&self) -> Vec<u8> {
        self.material
            .lock()
            .map(|m| m.cert_der.clone())
            .unwrap_or_default()
    }

    pub fn cert_pem(&self) -> String {
        self.material
            .lock()
            .map(|m| m.cert_pem.clone())
            .unwrap_or_default()
    }

    pub fn cert_path(&self) -> String {
        self.cert_path.as_ref().clone()
    }

    pub fn regenerate(&self) -> Result<Vec<u8>, String> {
        let mut material = self.material.lock().map_err(|_| "CA mutex poisoned")?;
        let cert_path = Path::new(self.cert_path.as_str());
        let key_path = Path::new(self.key_path.as_str());
        let new_mat = Self::generate_and_save(cert_path, key_path)?;
        let der = new_mat.cert_der.clone();
        *material = new_mat;
        self.generation.fetch_add(1, Ordering::AcqRel);
        if let Ok(mut cache) = self.leaf_cache.lock() {
            cache.clear();
        }
        self.installed_flag.store(false, Ordering::Relaxed);
        Ok(der)
    }

    pub fn status(&self) -> CertStatus {
        let der = self.cert_der();
        let installed = self.refresh_installed();
        let firefox_roots_enabled = crate::system::win_cert::is_firefox_enterprise_roots_enabled();
        let fingerprint = simple_hex_fingerprint(&der);
        CertStatus {
            exists: !der.is_empty(),
            installed,
            firefox_roots_enabled,
            common_name: "AdGod Personal Root CA".to_string(),
            cert_path: self.cert_path(),
            fingerprint,
        }
    }

    pub fn server_config_for_host(&self, host: &str) -> Result<Arc<ServerConfig>, String> {
        self.server_config_for_hosts(host, None)
    }

    pub fn cached_server_config_for_hosts(
        &self,
        primary: &str,
        extra_san: Option<&str>,
    ) -> Option<Arc<ServerConfig>> {
        let (_, _, cache_key) = Self::normalize_host_key(primary, extra_san);
        let mut cache = self.leaf_cache.lock().ok()?;
        cache.get(&cache_key).cloned()
    }

    pub async fn server_config_for_hosts_async(
        &self,
        primary: String,
        extra_san: Option<String>,
    ) -> Result<Arc<ServerConfig>, String> {
        if let Some(cfg) = self.cached_server_config_for_hosts(&primary, extra_san.as_deref()) {
            return Ok(cfg);
        }
        let ca = self.clone();
        tokio::task::spawn_blocking(move || {
            ca.server_config_for_hosts(&primary, extra_san.as_deref())
        })
        .await
        .map_err(|e| format!("Leaf cert task failed: {e}"))?
    }

    fn normalize_host_key(primary: &str, extra_san: Option<&str>) -> (String, Option<String>, String) {
        let clean_primary = primary.trim().trim_end_matches('.').to_ascii_lowercase();
        let clean_extra = extra_san
            .map(|s| s.trim().trim_end_matches('.').to_ascii_lowercase())
            .filter(|s| !s.is_empty() && s != &clean_primary);
        let cache_key = match &clean_extra {
            Some(ex) => format!("{clean_primary}|{ex}"),
            None => clean_primary.clone(),
        };
        (clean_primary, clean_extra, cache_key)
    }

    pub fn server_config_for_hosts(
        &self,
        primary: &str,
        extra_san: Option<&str>,
    ) -> Result<Arc<ServerConfig>, String> {
        let (clean_primary, clean_extra, cache_key) = Self::normalize_host_key(primary, extra_san);
        if let Ok(mut cache) = self.leaf_cache.lock() {
            if let Some(cfg) = cache.get(&cache_key) {
                return Ok(cfg.clone());
            }
        }

        // Coalesce concurrent leaf certificate minting for the same host key.
        let (flight, guard) = {
            let mut map = self
                .inflight
                .lock()
                .map_err(|_| "CA inflight mutex poisoned".to_string())?;
            if let Some(existing) = map.get(&cache_key) {
                (existing.clone(), None)
            } else {
                let flight = Arc::new(LeafFlight {
                    state: Mutex::new(None),
                    cv: Condvar::new(),
                });
                map.insert(cache_key.clone(), flight.clone());
                let guard = LeafFlightGuard {
                    inflight: &self.inflight,
                    key: cache_key.clone(),
                    flight: flight.clone(),
                    completed: false,
                };
                (flight, Some(guard))
            }
        };

        let Some(mut guard) = guard else {
            let mut slot = flight
                .state
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            while slot.is_none() {
                slot = flight.cv.wait(slot).unwrap_or_else(|e| e.into_inner());
            }
            return slot
                .as_ref()
                .expect("wait loop ensured result")
                .clone();
        };

        let mint_result = self.mint_and_cache_leaf(&clean_primary, clean_extra.as_deref(), &cache_key);
        {
            let mut slot = flight.state.lock().unwrap_or_else(|e| e.into_inner());
            *slot = Some(mint_result.clone());
            flight.cv.notify_all();
        }
        guard.completed = true;
        drop(guard);
        mint_result
    }

    fn mint_and_cache_leaf(
        &self,
        clean_primary: &str,
        clean_extra: Option<&str>,
        cache_key: &str,
    ) -> Result<Arc<ServerConfig>, String> {
        if let Ok(mut cache) = self.leaf_cache.lock() {
            if let Some(cfg) = cache.get(cache_key) {
                return Ok(cfg.clone());
            }
        }

        let gen_before = self.generation.load(Ordering::Acquire);

        // Build parameters & generate keypair OUTSIDE the CA material lock.
        let mut params = CertificateParams::default();
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, clean_primary);
        params.distinguished_name = dn;
        params.use_authority_key_identifier_extension = true;
        params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyEncipherment,
        ];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let now = OffsetDateTime::now_utc();
        params.not_before = now - Duration::days(1);
        params.not_after = now + Duration::days(30);

        let mut sans: Vec<SanType> = Vec::new();
        let push_san = |target: &str, out: &mut Vec<SanType>| -> Result<(), String> {
            if let Ok(ip) = target.parse::<IpAddr>() {
                out.push(SanType::IpAddress(ip));
            } else {
                let dns_name = target
                    .to_string()
                    .try_into()
                    .map_err(|_| format!("Invalid DNS name for cert: {target}"))?;
                out.push(SanType::DnsName(dns_name));
            }
            Ok(())
        };
        push_san(clean_primary, &mut sans)?;
        if let Some(ex) = clean_extra {
            let _ = push_san(ex, &mut sans);
        }
        params.subject_alt_names = sans;

        let leaf_key = KeyPair::generate().map_err(|e| format!("Leaf keygen err: {e}"))?;

        let (leaf_der, ca_der) = {
            let mat = self
                .material
                .lock()
                .map_err(|_| "CA mutex poisoned".to_string())?;
            if self.generation.load(Ordering::Acquire) != gen_before {
                return Err("CA changed during signing; retry the connection".into());
            }
            let leaf_cert = params
                .signed_by(&leaf_key, &mat.issuer_cert, &mat.issuer_key)
                .map_err(|e| format!("Leaf signing err: {e}"))?;
            (leaf_cert.der().to_vec(), mat.cert_der.clone())
        };
        let leaf_key_der = leaf_key.serialize_der();

        let cert_chain = vec![CertificateDer::from(leaf_der), CertificateDer::from(ca_der)];
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key_der));
        let mut cfg = ServerConfig::builder_with_provider(
            rustls::crypto::CryptoProvider::get_default()
                .cloned()
                .ok_or("TLS provider not initialized")?,
        )
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_no_client_auth()
        .with_single_cert(cert_chain, key)
        .map_err(|e| format!("TLS ServerConfig build err: {e}"))?;
        cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let arc_cfg = Arc::new(cfg);

        // Regeneration takes material -> leaf_cache in the same order.
        let _mat = self.material.lock().map_err(|_| "CA mutex poisoned")?;
        if self.generation.load(Ordering::Acquire) != gen_before {
            return Err("CA changed during signing; retry the connection".into());
        }
        if let Ok(mut cache) = self.leaf_cache.lock() {
            cache.put(cache_key.to_string(), arc_cfg.clone());
        }
        Ok(arc_cfg)
    }
}

fn simple_hex_fingerprint(der: &[u8]) -> String {
    let mut h1: u64 = 0xcbf29ce484222325;
    let mut h2: u64 = 0x84222325cbf29ce4;
    for (i, b) in der.iter().enumerate() {
        h1 ^= *b as u64;
        h1 = h1.wrapping_mul(0x100000001b3);
        h2 ^= (*b as u64).wrapping_add(i as u64);
        h2 = h2.wrapping_mul(0x100000001b3);
    }
    let full = format!("{h1:016X}{h2:016X}");
    full.as_bytes()
        .chunks(4)
        .map(|c| std::str::from_utf8(c).unwrap_or(""))
        .collect::<Vec<_>>()
        .join(":")
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::pki_types::ServerName;
    use rustls::{ClientConfig, RootCertStore};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio_rustls::{TlsAcceptor, TlsConnector};
    use uuid::Uuid;

    #[tokio::test]
    async fn regeneration_discards_cached_leaves_and_old_trust() {
        crate::install_crypto_provider();
        let tmp = std::env::temp_dir().join(format!("adgod_ca_rotate_{}", Uuid::new_v4()));
        let ca = CertificateAuthority::load_or_create(&tmp).unwrap();
        let original = ca.cert_der();
        let before = ca.server_config_for_host("example.test").unwrap();
        ca.set_installed_for_test(true);
        let new_der = ca.regenerate().unwrap();
        assert_ne!(new_der, original);
        assert!(!ca.is_installed());
        let after = ca.server_config_for_host("example.test").unwrap();
        assert!(!Arc::ptr_eq(&before, &after));
        assert_eq!(CertificateAuthority::load_or_create(&tmp).unwrap().cert_der(), new_der);
        fs::remove_dir_all(tmp).unwrap();
    }

    #[tokio::test]
    async fn reloaded_ca_signs_leaf_trusted_by_original_root_der() {
        crate::install_crypto_provider();
        let tmp = std::env::temp_dir().join(format!("adgod_ca_reload_{}", Uuid::new_v4()));
        fs::create_dir_all(&tmp).unwrap();

        let ca1 = CertificateAuthority::load_or_create(&tmp).unwrap();
        let original_root_der = ca1.cert_der();
        drop(ca1);

        // Reload from disk (simulates app restart)
        let ca2 = CertificateAuthority::load_or_create(&tmp).unwrap();
        let server_cfg = ca2.server_config_for_host("example.test").unwrap();
        assert_eq!(
            server_cfg.alpn_protocols,
            vec![b"h2".to_vec(), b"http/1.1".to_vec()]
        );

        let mut roots = RootCertStore::empty();
        roots.add(CertificateDer::from(original_root_der)).unwrap();
        let client_cfg = ClientConfig::builder_with_provider(
            rustls::crypto::CryptoProvider::get_default().unwrap().clone(),
        )
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let srv = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let acceptor = TlsAcceptor::from(server_cfg);
            let mut tls = acceptor.accept(stream).await.unwrap();
            tls.write_all(b"TLS_OK").await.unwrap();
            tls.shutdown().await.unwrap();
        });

        let tcp = TcpStream::connect(addr).await.unwrap();
        let connector = TlsConnector::from(Arc::new(client_cfg));
        let sni = ServerName::try_from("example.test".to_string()).unwrap();
        let mut tls = connector.connect(sni, tcp).await.unwrap();
        let mut buf = Vec::new();
        tls.read_to_end(&mut buf).await.unwrap();
        assert_eq!(&buf, b"TLS_OK");

        srv.await.unwrap();
        let _ = fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn leaf_cert_includes_both_sni_and_connect_ip() {
        crate::install_crypto_provider();
        let tmp = std::env::temp_dir().join(format!("adgod_ca_san_{}", Uuid::new_v4()));
        fs::create_dir_all(&tmp).unwrap();

        let ca = CertificateAuthority::load_or_create(&tmp).unwrap();
        let root_der = ca.cert_der();
        let server_cfg = ca
            .server_config_for_hosts("sni.example.test", Some("127.0.0.1"))
            .unwrap();

        let mut roots = RootCertStore::empty();
        roots.add(CertificateDer::from(root_der)).unwrap();
        let client_cfg = Arc::new(
            ClientConfig::builder_with_provider(
                rustls::crypto::CryptoProvider::get_default().unwrap().clone(),
            )
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let srv = tokio::spawn(async move {
            for _ in 0..2 {
                let (stream, _) = listener.accept().await.unwrap();
                let acceptor = TlsAcceptor::from(server_cfg.clone());
                let mut tls = acceptor.accept(stream).await.unwrap();
                tls.write_all(b"OK").await.unwrap();
                tls.shutdown().await.unwrap();
            }
        });

        // Handshake using SNI hostname
        let t1 = TcpStream::connect(addr).await.unwrap();
        let mut c1 = TlsConnector::from(client_cfg.clone())
            .connect(
                ServerName::try_from("sni.example.test".to_string()).unwrap(),
                t1,
            )
            .await
            .unwrap();
        let mut b1 = Vec::new();
        c1.read_to_end(&mut b1).await.unwrap();
        assert_eq!(&b1, b"OK");

        // Handshake using IP address SAN
        let t2 = TcpStream::connect(addr).await.unwrap();
        let mut c2 = TlsConnector::from(client_cfg)
            .connect(ServerName::try_from("127.0.0.1".to_string()).unwrap(), t2)
            .await
            .unwrap();
        let mut b2 = Vec::new();
        c2.read_to_end(&mut b2).await.unwrap();
        assert_eq!(&b2, b"OK");

        srv.await.unwrap();
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn concurrent_leaf_minting_coalesces_into_single_config() {
        crate::install_crypto_provider();
        let tmp = std::env::temp_dir().join(format!("adgod_ca_sf_{}", Uuid::new_v4()));
        fs::create_dir_all(&tmp).unwrap();
        let ca = CertificateAuthority::load_or_create(&tmp).unwrap();

        let barrier = Arc::new(std::sync::Barrier::new(8));
        let handles: Vec<_> = (0..8)
            .map(|_| {
                let ca = ca.clone();
                let barrier = barrier.clone();
                std::thread::spawn(move || {
                    barrier.wait();
                    ca.server_config_for_host("coalesce.example.test").unwrap()
                })
            })
            .collect();

        let configs: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        for cfg in &configs[1..] {
            assert!(Arc::ptr_eq(&configs[0], cfg));
        }
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn generated_cas_have_distinct_subject_dns() {
        crate::install_crypto_provider();
        let tmp1 = std::env::temp_dir().join(format!("adgod_ca_dn1_{}", Uuid::new_v4()));
        let tmp2 = std::env::temp_dir().join(format!("adgod_ca_dn2_{}", Uuid::new_v4()));
        let ca1 = CertificateAuthority::load_or_create(&tmp1).unwrap();
        let ca2 = CertificateAuthority::load_or_create(&tmp2).unwrap();
        let p1 = CertificateParams::from_ca_cert_pem(&ca1.cert_pem()).unwrap();
        let p2 = CertificateParams::from_ca_cert_pem(&ca2.cert_pem()).unwrap();
        let cn1 = p1
            .distinguished_name
            .get(&DnType::CommonName)
            .cloned();
        let cn2 = p2
            .distinguished_name
            .get(&DnType::CommonName)
            .cloned();
        assert_ne!(cn1, cn2, "newly generated CAs must have distinct Subject CNs");
        assert!(cn1
            .as_ref()
            .and_then(|v| match v {
                rcgen::DnValue::Utf8String(s) => Some(s.as_str()),
                rcgen::DnValue::PrintableString(s) => Some(s.as_str()),
                _ => None,
            })
            .is_some_and(|s| s.starts_with("AdGod Personal Root CA (")));
        let _ = fs::remove_dir_all(&tmp1);
        let _ = fs::remove_dir_all(&tmp2);
    }
}
