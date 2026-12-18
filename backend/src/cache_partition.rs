/// Cache partitioning for multi-tenant isolation (#92).
///
/// Each tenant operates within its own logical partition of the cache,
/// ensuring that keys from one tenant cannot collide with or leak into
/// another tenant's data.  Partition statistics are tracked per-tenant
/// so operators can observe per-tenant cache activity.
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::clock::{Clock, SystemClock};

// ── Key namespacing ───────────────────────────────────────────────────────────

/// Separator used between tenant ID and cache key.
const KEY_SEP: char = ':';

/// Return a namespaced cache key for the given tenant and logical key.
///
/// ```
/// # use ethos_protocol_backend::cache_partition::namespaced_key;
/// let k = namespaced_key("tenant_abc", "vault:42");
/// assert_eq!(k, "tenant_abc:vault:42");
/// ```
pub fn namespaced_key(tenant_id: &str, key: &str) -> String {
    format!("{tenant_id}{KEY_SEP}{key}")
}

/// Extract the tenant ID and original key from a namespaced key.
/// Returns `None` if the key does not contain the separator.
pub fn parse_namespaced_key(namespaced: &str) -> Option<(&str, &str)> {
    namespaced
        .find(KEY_SEP)
        .map(|pos| (&namespaced[..pos], &namespaced[pos + 1..]))
}

// ── Partition entry ───────────────────────────────────────────────────────────

struct PartitionEntry {
    value: String,
    inserted_at: Duration,
    ttl: Duration,
}

impl PartitionEntry {
    fn new(value: String, ttl: Duration, now: Duration) -> Self {
        Self {
            value,
            inserted_at: now,
            ttl,
        }
    }

    fn is_expired(&self, now: Duration) -> bool {
        now.saturating_sub(self.inserted_at) >= self.ttl
    }
}

// ── Per-tenant partition statistics ──────────────────────────────────────────

/// Statistics for a single tenant partition.
#[derive(Debug, Clone, Default)]
pub struct PartitionStats {
    /// Number of keys currently alive (non-expired) in this partition.
    pub live_keys: usize,
    /// Cumulative cache hits for this partition since creation.
    pub hits: u64,
    /// Cumulative cache misses for this partition since creation.
    pub misses: u64,
    /// Cumulative evictions (expired entries removed on read) for this partition.
    pub evictions: u64,
}

impl PartitionStats {
    /// Cache-hit ratio in the range `[0.0, 1.0]`.  Returns `None` when no
    /// accesses have been recorded yet.
    pub fn hit_ratio(&self) -> Option<f64> {
        let total = self.hits.saturating_add(self.misses);
        if total == 0 {
            None
        } else {
            // Lossy conversion is intentional here: hit/miss counters are
            // statistics, and an approximate ratio is acceptable even if the
            // counters exceed 2^53.
            Some(self.hits as f64 / total as f64)
        }
    }
}

// ── Tenant partition (internal) ───────────────────────────────────────────────

struct TenantPartition {
    data: HashMap<String, PartitionEntry>,
    hits: u64,
    misses: u64,
    evictions: u64,
}

impl TenantPartition {
    fn new() -> Self {
        Self {
            data: HashMap::new(),
            hits: 0,
            misses: 0,
            evictions: 0,
        }
    }

    /// Insert a value under the given (non-namespaced) key.
    fn insert(&mut self, key: &str, value: String, ttl: Duration, now: Duration) {
        self.data
            .insert(key.to_string(), PartitionEntry::new(value, ttl, now));
    }

    /// Get a value. Returns `None` on miss or expiry (and bumps the
    /// eviction counter if the entry was expired).
    fn get(&mut self, key: &str, now: Duration) -> Option<String> {
        match self.data.get(key) {
            Some(entry) if !entry.is_expired(now) => {
                self.hits = self.hits.saturating_add(1);
                Some(entry.value.clone())
            }
            Some(_expired) => {
                self.evictions = self.evictions.saturating_add(1);
                self.misses = self.misses.saturating_add(1);
                self.data.remove(key);
                None
            }
            None => {
                self.misses = self.misses.saturating_add(1);
                None
            }
        }
    }

    /// Remove a single key from the partition.
    fn remove(&mut self, key: &str) {
        self.data.remove(key);
    }

    /// Remove all entries from the partition.
    fn clear(&mut self) {
        self.data.clear();
    }

    /// Count live (non-expired) keys.
    fn live_key_count(&self, now: Duration) -> usize {
        self.data.values().filter(|e| !e.is_expired(now)).count()
    }

    fn stats(&self, now: Duration) -> PartitionStats {
        PartitionStats {
            live_keys: self.live_key_count(now),
            hits: self.hits,
            misses: self.misses,
            evictions: self.evictions,
        }
    }
}

// ── Public PartitionedCache ───────────────────────────────────────────────────

/// Thread-safe, tenant-partitioned cache.
///
/// All entries are stored under tenant-namespaced keys (`tenant:key`),
/// providing strict isolation between tenants.  Each tenant's partition
/// is created lazily on first access.
///
/// # Example
/// ```
/// # use std::time::Duration;
/// # use ethos_protocol_backend::cache_partition::PartitionedCache;
/// let cache = PartitionedCache::new(Duration::from_secs(300));
///
/// cache.set("tenant_a", "vault:1", "data".to_string());
/// assert_eq!(cache.get("tenant_a", "vault:1"), Some("data".to_string()));
///
/// // tenant_b cannot see tenant_a's data
/// assert!(cache.get("tenant_b", "vault:1").is_none());
/// ```
pub struct PartitionedCache {
    partitions: Arc<Mutex<HashMap<String, TenantPartition>>>,
    default_ttl: Duration,
    clock: Arc<dyn Clock>,
}

impl PartitionedCache {
    /// Create a new cache with the given default TTL, using the system clock.
    pub fn new(default_ttl: Duration) -> Self {
        Self::with_clock(default_ttl, Arc::new(SystemClock))
    }

    /// Create a new cache with the given default TTL and an injected clock.
    ///
    /// Injecting a clock allows tests to advance time deterministically
    /// instead of sleeping on the wall clock.
    pub fn with_clock(default_ttl: Duration, clock: Arc<dyn Clock>) -> Self {
        Self {
            partitions: Arc::new(Mutex::new(HashMap::new())),
            default_ttl,
            clock,
        }
    }

    /// Create with the default 5-minute TTL.
    pub fn with_default_ttl() -> Self {
        Self::new(Duration::from_secs(300))
    }

    fn now(&self) -> Duration {
        self.clock.now()
    }

    // ── Core get / set / remove ───────────────────────────────────────────────

    /// Insert a value for the given tenant and key using the default TTL.
    pub fn set(&self, tenant_id: &str, key: &str, value: String) {
        self.set_with_ttl(tenant_id, key, value, self.default_ttl);
    }

    /// Insert a value with a custom TTL.
    pub fn set_with_ttl(&self, tenant_id: &str, key: &str, value: String, ttl: Duration) {
        let now = self.now();
        let mut partitions = self.partitions.lock().unwrap_or_else(|p| p.into_inner());
        partitions
            .entry(tenant_id.to_string())
            .or_insert_with(TenantPartition::new)
            .insert(key, value, ttl, now);
    }

    /// Retrieve a value for the given tenant and key.
    ///
    /// Returns `None` on cache miss or if the entry has expired.
    pub fn get(&self, tenant_id: &str, key: &str) -> Option<String> {
        let now = self.now();
        let mut partitions = self.partitions.lock().unwrap_or_else(|p| p.into_inner());
        partitions
            .get_mut(tenant_id)
            .and_then(|p| p.get(key, now))
    }

    /// Remove a single key from the given tenant's partition.
    pub fn remove(&self, tenant_id: &str, key: &str) {
        let mut partitions = self.partitions.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(p) = partitions.get_mut(tenant_id) {
            p.remove(key);
        }
    }

    /// Remove all entries for the given tenant.
    pub fn clear_tenant(&self, tenant_id: &str) {
        let mut partitions = self.partitions.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(p) = partitions.get_mut(tenant_id) {
            p.clear();
        }
    }

    /// Remove all entries across all tenants.
    pub fn clear_all(&self) {
        let mut partitions = self.partitions.lock().unwrap_or_else(|p| p.into_inner());
        for p in partitions.values_mut() {
            p.clear();
        }
    }

    // ── Isolation enforcement ─────────────────────────────────────────────────

    /// Verify that `tenant_id` does not contain the key-separator character,
    /// which could be used to craft a key that crosses tenant boundaries.
    ///
    /// Returns `Err` if the tenant ID is invalid.
    pub fn validate_tenant_id(tenant_id: &str) -> Result<(), String> {
        if tenant_id.is_empty() {
            return Err("tenant_id must not be empty".into());
        }
        if tenant_id.contains(KEY_SEP) {
            return Err(format!(
                "tenant_id must not contain the separator character '{KEY_SEP}'"
            ));
        }
        Ok(())
    }

    /// Like `set`, but returns `Err` if the tenant ID is invalid.
    pub fn set_safe(
        &self,
        tenant_id: &str,
        key: &str,
        value: String,
    ) -> Result<(), String> {
        Self::validate_tenant_id(tenant_id)?;
        self.set(tenant_id, key, value);
        Ok(())
    }

    /// Like `get`, but returns `Err` if the tenant ID is invalid.
    pub fn get_safe(
        &self,
        tenant_id: &str,
        key: &str,
    ) -> Result<Option<String>, String> {
        Self::validate_tenant_id(tenant_id)?;
        Ok(self.get(tenant_id, key))
    }

    // ── Partition statistics ──────────────────────────────────────────────────

    /// Return statistics for a single tenant's partition.
    ///
    /// Returns `None` if the tenant has never accessed the cache.
    pub fn partition_stats(&self, tenant_id: &str) -> Option<PartitionStats> {
        let now = self.now();
        let partitions = self.partitions.lock().unwrap_or_else(|p| p.into_inner());
        partitions.get(tenant_id).map(|p| p.stats(now))
    }

    /// Return statistics for all known tenant partitions.
    pub fn all_partition_stats(&self) -> HashMap<String, PartitionStats> {
        let now = self.now();
        let partitions = self.partitions.lock().unwrap_or_else(|p| p.into_inner());
        partitions
            .iter()
            .map(|(id, p)| (id.clone(), p.stats(now)))
            .collect()
    }

    /// Return the number of known tenant partitions (including empty ones).
    pub fn tenant_count(&self) -> usize {
        self.partitions.lock().unwrap_or_else(|p| p.into_inner()).len()
    }
}

impl Default for PartitionedCache {
    fn default() -> Self {
        Self::with_default_ttl()
    }
}

// ── Unit tests ────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::Duration;

    /// Deterministic fake clock for tests: time only moves when `advance`
    /// is called, so no test needs to sleep on the wall clock.
    struct FakeClock {
        now_ms: AtomicU64,
    }

    impl FakeClock {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                now_ms: AtomicU64::new(0),
            })
        }

        fn advance(&self, by: Duration) {
            let delta = u64::try_from(by.as_millis()).unwrap_or(u64::MAX);
            self.now_ms.fetch_add(delta, Ordering::SeqCst);
        }
    }

    impl Clock for FakeClock {
        fn now(&self) -> Duration {
            Duration::from_millis(self.now_ms.load(Ordering::SeqCst))
        }
    }

    fn cache_with_fake_clock(default_ttl: Duration) -> (PartitionedCache, Arc<FakeClock>) {
        let clock = FakeClock::new();
        let cache = PartitionedCache::with_clock(default_ttl, clock.clone());
        (cache, clock)
    }

    // ── namespaced_key ────────────────────────────────────────────────────────

    #[test]
    fn test_namespaced_key_format() {
        assert_eq!(namespaced_key("tenant_a", "vault:1"), "tenant_a:vault:1");
    }

    #[test]
    fn test_parse_namespaced_key_valid() {
        let (tenant, key) = parse_namespaced_key("tenant_a:vault:1").unwrap();
        assert_eq!(tenant, "tenant_a");
        assert_eq!(key, "vault:1");
    }

    #[test]
    fn test_parse_namespaced_key_no_separator() {
        assert!(parse_namespaced_key("no_separator").is_none());
    }

    // ── set / get ─────────────────────────────────────────────────────────────

    #[test]
    fn test_set_and_get_same_tenant() {
        let cache = PartitionedCache::new(Duration::from_secs(60));
        cache.set("tenant_a", "k1", "value1".to_string());
        assert_eq!(cache.get("tenant_a", "k1"), Some("value1".to_string()));
    }

    #[test]
    fn test_get_miss_on_empty_cache() {
        let cache = PartitionedCache::new(Duration::from_secs(60));
        assert!(cache.get("tenant_a", "k1").is_none());
    }

    // ── Tenant isolation ──────────────────────────────────────────────────────

    #[test]
    fn test_tenant_isolation_different_tenants_same_key() {
        let cache = PartitionedCache::new(Duration::from_secs(60));
        cache.set("tenant_a", "vault:1", "data_a".to_string());
        cache.set("tenant_b", "vault:1", "data_b".to_string());

        assert_eq!(
            cache.get("tenant_a", "vault:1"),
            Some("data_a".to_string())
        );
        assert_eq!(
            cache.get("tenant_b", "vault:1"),
            Some("data_b".to_string())
        );
    }

    #[test]
    fn test_tenant_a_cannot_read_tenant_b_data() {
        let cache = PartitionedCache::new(Duration::from_secs(60));
        cache.set("tenant_b", "secret", "sensitive".to_string());
        assert!(cache.get("tenant_a", "secret").is_none());
    }

    #[test]
    fn test_clear_tenant_only_removes_that_tenant() {
        let cache = PartitionedCache::new(Duration::from_secs(60));
        cache.set("tenant_a", "k1", "a".to_string());
        cache.set("tenant_b", "k1", "b".to_string());

        cache.clear_tenant("tenant_a");

        assert!(cache.get("tenant_a", "k1").is_none());
        assert_eq!(cache.get("tenant_b", "k1"), Some("b".to_string()));
    }

    #[test]
    fn test_clear_all_removes_all_tenants() {
        let cache = PartitionedCache::new(Duration::from_secs(60));
        cache.set("tenant_a", "k1", "a".to_string());
        cache.set("tenant_b", "k1", "b".to_string());

        cache.clear_all();

        assert!(cache.get("tenant_a", "k1").is_none());
        assert!(cache.get("tenant_b", "k1").is_none());
    }

    // ── TTL expiry ────────────────────────────────────────────────────────────

    #[test]
    fn test_entry_expires_after_ttl() {
        let (cache, clock) = cache_with_fake_clock(Duration::from_millis(1));
        cache.set("tenant_a", "k1", "value".to_string());
        clock.advance(Duration::from_millis(5));
        assert!(cache.get("tenant_a", "k1").is_none());
    }

    #[test]
    fn test_set_with_custom_ttl() {
        let (cache, clock) = cache_with_fake_clock(Duration::from_secs(60));
        // Override with a very short TTL.
        cache.set_with_ttl(
            "tenant_a",
            "k1",
            "value".to_string(),
            Duration::from_millis(1),
        );
        clock.advance(Duration::from_millis(5));
        assert!(cache.get("tenant_a", "k1").is_none());
    }

    // ── remove ────────────────────────────────────────────────────────────────

    #[test]
    fn test_remove_specific_key() {
        let cache = PartitionedCache::new(Duration::from_secs(60));
        cache.set("tenant_a", "k1", "v1".to_string());
        cache.set("tenant_a", "k2", "v2".to_string());

        cache.remove("tenant_a", "k1");

        assert!(cache.get("tenant_a", "k1").is_none());
        assert_eq!(cache.get("tenant_a", "k2"), Some("v2".to_string()));
    }

    // ── validate_tenant_id ────────────────────────────────────────────────────

    #[test]
    fn test_validate_empty_tenant_id_rejected() {
        assert!(PartitionedCache::validate_tenant_id("").is_err());
    }

    #[test]
    fn test_validate_tenant_id_with_separator_rejected() {
        assert!(PartitionedCache::validate_tenant_id("bad:id").is_err());
    }

    #[test]
    fn test_validate_valid_tenant_id_accepted() {
        assert!(PartitionedCache::validate_tenant_id("tenant_abc_123").is_ok());
    }

    #[test]
    fn test_set_safe_rejects_invalid_tenant_id() {
        let cache = PartitionedCache::new(Duration::from_secs(60));
        let result = cache.set_safe("bad:tenant", "k", "v".to_string());
        assert!(result.is_err());
    }

    #[test]
    fn test_get_safe_rejects_invalid_tenant_id() {
        let cache = PartitionedCache::new(Duration::from_secs(60));
        let result = cache.get_safe("bad:tenant", "k");
        assert!(result.is_err());
    }

    // ── Partition statistics ──────────────────────────────────────────────────

    #[test]
    fn test_partition_stats_none_for_unknown_tenant() {
        let cache = PartitionedCache::new(Duration::from_secs(60));
        assert!(cache.partition_stats("unknown").is_none());
    }

    #[test]
    fn test_partition_stats_tracks_hits_and_misses() {
        let cache = PartitionedCache::new(Duration::from_secs(60));
        cache.set("tenant_a", "k1", "v".to_string());

        // One hit
        let _ = cache.get("tenant_a", "k1");
        // One miss
        let _ = cache.get("tenant_a", "missing");

        let stats = cache.partition_stats("tenant_a").unwrap();
        assert_eq!(stats.hits, 1);
        assert_eq!(stats.misses, 1);
    }

    #[test]
    fn test_partition_stats_hit_ratio() {
        let cache = PartitionedCache::new(Duration::from_secs(60));
        cache.set("tenant_a", "k1", "v".to_string());

        // 2 hits, 0 misses
        let _ = cache.get("tenant_a", "k1");
        let _ = cache.get("tenant_a", "k1");

        let stats = cache.partition_stats("tenant_a").unwrap();
        assert_eq!(stats.hit_ratio(), Some(1.0));
    }

    #[test]
    fn test_partition_stats_evictions_on_expiry() {
        let (cache, clock) = cache_with_fake_clock(Duration::from_millis(1));
        cache.set("tenant_a", "k1", "v".to_string());
        clock.advance(Duration::from_millis(5));
        // Accessing an expired entry should increment evictions.
        let _ = cache.get("tenant_a", "k1");

        let stats = cache.partition_stats("tenant_a").unwrap();
        assert_eq!(stats.evictions, 1);
    }

    #[test]
    fn test_partition_stats_live_keys() {
        let cache = PartitionedCache::new(Duration::from_secs(60));
        cache.set("tenant_a", "k1", "v1".to_string());
        cache.set("tenant_a", "k2", "v2".to_string());

        let stats = cache.partition_stats("tenant_a").unwrap();
        assert_eq!(stats.live_keys, 2);
    }

    #[test]
    fn test_all_partition_stats_returns_all_tenants() {
        let cache = PartitionedCache::new(Duration::from_secs(60));
        cache.set("tenant_a", "k1", "v".to_string());
        cache.set("tenant_b", "k1", "v".to_string());

        let all = cache.all_partition_stats();
        assert!(all.contains_key("tenant_a"));
        assert!(all.contains_key("tenant_b"));
    }

    #[test]
    fn test_tenant_count() {
        let cache = PartitionedCache::new(Duration::from_secs(60));
        assert_eq!(cache.tenant_count(), 0);
        cache.set("tenant_a", "k", "v".to_string());
        cache.set("tenant_b", "k", "v".to_string());
        assert_eq!(cache.tenant_count(), 2);
    }

    #[test]
    fn test_stats_no_hit_ratio_when_no_accesses() {
        let cache = PartitionedCache::new(Duration::from_secs(60));
        cache.set("tenant_a", "k1", "v".to_string());
        // No gets yet
        let stats = cache.partition_stats("tenant_a").unwrap();
        assert_eq!(stats.hit_ratio(), None);
    }

    // ── Playground / production isolation (docs/playground.md) ──────────────────
    //
    // The Playground (docs/playground.md, backend/simulator.html) shares the
    // same `PartitionedCache` mechanism used for multi-tenant isolation.
    // Playground state is namespaced under the "playground" tenant id and
    // production state under "production" — the same guarantee that keeps
    // tenant_a's data invisible to tenant_b keeps playground writes from
    // ever appearing in a production read, and vice versa.

    const PLAYGROUND_TENANT: &str = "playground";
    const PRODUCTION_TENANT: &str = "production";

    #[test]
    fn test_playground_writes_never_appear_in_production_reads() {
        let cache = PartitionedCache::new(Duration::from_secs(60));
        cache.set(PLAYGROUND_TENANT, "vault:1", "playground_data".to_string());

        // Production has never written "vault:1" itself, so it must read
        // as a miss even though the playground has a value under that key.
        assert!(cache.get(PRODUCTION_TENANT, "vault:1").is_none());
    }

    #[test]
    fn test_production_writes_never_appear_in_playground_reads() {
        let cache = PartitionedCache::new(Duration::from_secs(60));
        cache.set(PRODUCTION_TENANT, "vault:1", "production_data".to_string());

        assert!(cache.get(PLAYGROUND_TENANT, "vault:1").is_none());
    }

    #[test]
    fn test_playground_and_production_can_hold_same_key_independently() {
        let cache = PartitionedCache::new(Duration::from_secs(60));
        cache.set(PLAYGROUND_TENANT, "vault:1", "playground_data".to_string());
        cache.set(PRODUCTION_TENANT, "vault:1", "production_data".to_string());

        assert_eq!(
            cache.get(PLAYGROUND_TENANT, "vault:1"),
            Some("playground_data".to_string())
        );
        assert_eq!(
            cache.get(PRODUCTION_TENANT, "vault:1"),
            Some("production_data".to_string())
        );
    }

    #[test]
    fn test_clearing_playground_does_not_affect_production() {
        let cache = PartitionedCache::new(Duration::from_secs(60));
        cache.set(PLAYGROUND_TENANT, "vault:1", "playground_data".to_string());
        cache.set(PRODUCTION_TENANT, "vault:1", "production_data".to_string());

        cache.clear_tenant(PLAYGROUND_TENANT);

        assert!(cache.get(PLAYGROUND_TENANT, "vault:1").is_none());
        assert_eq!(
            cache.get(PRODUCTION_TENANT, "vault:1"),
            Some("production_data".to_string())
        );
    }

    #[test]
    fn test_playground_namespaced_key_cannot_collide_with_production() {
        // Even at the raw namespaced-key level, "playground:vault:1" and
        // "production:vault:1" are distinct strings — there is no key a
        // playground write could use that would be read back as a
        // production key (or vice versa) via `parse_namespaced_key`.
        let playground_key = namespaced_key(PLAYGROUND_TENANT, "vault:1");
        let production_key = namespaced_key(PRODUCTION_TENANT, "vault:1");
        assert_ne!(playground_key, production_key);

        let (tenant, _) = parse_namespaced_key(&playground_key).unwrap();
        assert_eq!(tenant, PLAYGROUND_TENANT);
        assert_ne!(tenant, PRODUCTION_TENANT);
    }
}
