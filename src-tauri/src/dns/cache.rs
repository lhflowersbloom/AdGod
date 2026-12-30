use lru::LruCache;
use serde::{Deserialize, Serialize};
use std::num::NonZeroUsize;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const MAX_DNS_WIRE_BYTES: usize = u16::MAX as usize;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DnsCacheStats {
    pub entries: usize,
    pub hits: u64,
    pub misses: u64,
    pub hit_rate: f64,
}

struct CachedEntry {
    wire_bytes: Vec<u8>,
    expires_at: Instant,
}

struct CacheInner {
    generation: u64,
    map: LruCache<(String, u16), CachedEntry>,
    hits: u64,
    misses: u64,
}

#[derive(Clone)]
pub struct DnsCache {
    inner: Arc<Mutex<CacheInner>>,
}

impl DnsCache {
    fn normalize_domain(domain: &str) -> String {
        domain.trim().trim_end_matches('.').to_ascii_lowercase()
    }

    pub fn new(capacity: usize) -> Self {
        let cap = NonZeroUsize::new(capacity.max(64)).unwrap();
        Self {
            inner: Arc::new(Mutex::new(CacheInner {
                generation: 0,
                map: LruCache::new(cap),
                hits: 0,
                misses: 0,
            })),
        }
    }

    pub fn get(&self, domain: &str, qtype: u16, tx_id: u16) -> Option<Vec<u8>> {
        let key = (Self::normalize_domain(domain), qtype);
        let mut inner = self.inner.lock().ok()?;
        let now = Instant::now();
        if let Some(entry) = inner.map.get(&key) {
            if entry.expires_at > now {
                let mut bytes = entry.wire_bytes.clone();
                if bytes.len() >= 2 {
                    bytes[0..2].copy_from_slice(&tx_id.to_be_bytes());
                }
                inner.hits += 1;
                return Some(bytes);
            }
            inner.map.pop(&key);
        }
        inner.misses += 1;
        None
    }

    pub(super) fn peek(
        &self,
        generation: u64,
        domain: &str,
        qtype: u16,
        tx_id: u16,
    ) -> Option<Vec<u8>> {
        let key = (Self::normalize_domain(domain), qtype);
        let inner = self.inner.lock().ok()?;
        let entry = inner.map.peek(&key)?;
        if inner.generation != generation || entry.expires_at <= Instant::now() {
            return None;
        }
        let mut wire = entry.wire_bytes.clone();
        wire[..2].copy_from_slice(&tx_id.to_be_bytes());
        Some(wire)
    }

    pub fn generation(&self) -> u64 {
        self.inner
            .lock()
            .map(|inner| inner.generation)
            .unwrap_or_default()
    }

    pub fn insert(
        &self,
        generation: u64,
        domain: &str,
        qtype: u16,
        wire_bytes: Vec<u8>,
        ttl_secs: u32,
    ) {
        let clamped_ttl = ttl_secs.clamp(15, 3600);
        if wire_bytes.len() < 12 || wire_bytes.len() > MAX_DNS_WIRE_BYTES {
            return;
        }
        let key = (Self::normalize_domain(domain), qtype);
        if let Ok(mut inner) = self.inner.lock() {
            if inner.generation != generation {
                return;
            }
            inner.map.put(
                key,
                CachedEntry {
                    wire_bytes,
                    expires_at: Instant::now() + Duration::from_secs(clamped_ttl as u64),
                },
            );
        }
    }

    pub fn stats(&self) -> DnsCacheStats {
        if let Ok(inner) = self.inner.lock() {
            let total = inner.hits + inner.misses;
            let hit_rate = if total > 0 {
                (inner.hits as f64 / total as f64) * 100.0
            } else {
                0.0
            };
            return DnsCacheStats {
                entries: inner.map.len(),
                hits: inner.hits,
                misses: inner.misses,
                hit_rate,
            };
        }
        DnsCacheStats {
            entries: 0,
            hits: 0,
            misses: 0,
            hit_rate: 0.0,
        }
    }

    pub fn clear(&self) {
        if let Ok(mut inner) = self.inner.lock() {
            inner.map.clear();
            inner.generation = inner.generation.wrapping_add(1);
            inner.hits = 0;
            inner.misses = 0;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_domain_names_and_rewrites_transaction_id() {
        let cache = DnsCache::new(64);
        let mut response = vec![0u8; 12];
        response[0..2].copy_from_slice(&0x1234u16.to_be_bytes());
        cache.insert(0, "Example.COM.", 1, response, 60);

        let hit = cache.get(" example.com ", 1, 0xabcd).unwrap();
        assert_eq!(&hit[0..2], &0xabcdu16.to_be_bytes());
    }

    #[test]
    fn rejects_malformed_or_oversized_wire_responses() {
        let cache = DnsCache::new(64);
        cache.insert(0, "example.com", 1, vec![0; 11], 60);
        assert!(cache.get("example.com", 1, 1).is_none());

        cache.insert(0, "example.com", 1, vec![0; MAX_DNS_WIRE_BYTES + 1], 60);
        assert!(cache.get("example.com", 1, 1).is_none());
    }
}
