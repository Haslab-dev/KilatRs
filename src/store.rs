//! Unified async key-value `Store` trait and in-memory `MemoryStore` with TTL support.

use crate::response::KilatError;
use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

/// Boxed future type used by the async [`Store`] trait (no `async-trait` crate required).
pub type StoreFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Error returned by [`Store`] operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoreError(pub String);

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for StoreError {}

impl From<StoreError> for KilatError {
    fn from(err: StoreError) -> Self {
        KilatError::internal(err.0)
    }
}

/// Unified asynchronous key-value store trait for cache, sessions, rate-limiters, and state.
pub trait Store: Send + Sync {
    /// Retrieve the raw value for `key`, returning `None` if missing or expired.
    fn get(&self, key: &str) -> StoreFuture<'_, Result<Option<Vec<u8>>, StoreError>>;

    /// Store `val` under `key` with an optional time-to-live (`ttl`).
    fn set(
        &self,
        key: &str,
        val: Vec<u8>,
        ttl: Option<Duration>,
    ) -> StoreFuture<'_, Result<(), StoreError>>;

    /// Delete `key` from the store.
    fn delete(&self, key: &str) -> StoreFuture<'_, Result<(), StoreError>>;

    /// Atomically increment the integer stored at `key` by `delta` (initializing to `delta` if missing/expired).
    ///
    /// If `ttl` is `Some(d)`, the key's expiration is set/updated to `now + d`.
    /// If `ttl` is `None`, any existing expiration is preserved.
    fn incr(
        &self,
        key: &str,
        delta: i64,
        ttl: Option<Duration>,
    ) -> StoreFuture<'_, Result<i64, StoreError>>;
}

#[derive(Debug, Clone)]
struct Entry {
    value: Vec<u8>,
    expires_at: Option<Instant>,
}

impl Entry {
    fn is_expired(&self, now: Instant) -> bool {
        self.expires_at.map(|exp| now >= exp).unwrap_or(false)
    }
}

/// Thread-safe in-memory [`Store`] backed by `Arc<RwLock<HashMap<...>>>` with TTL expiration.
#[derive(Clone, Default)]
pub struct MemoryStore {
    inner: Arc<RwLock<HashMap<String, Entry>>>,
}

impl MemoryStore {
    /// Create a new empty [`MemoryStore`].
    pub fn new() -> Self {
        Self {
            inner: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    /// Remove all expired entries and return the number of evicted keys.
    pub fn cleanup_expired(&self) -> usize {
        let now = Instant::now();
        let mut map = self.inner.write().unwrap();
        let before = map.len();
        map.retain(|_, entry| !entry.is_expired(now));
        before - map.len()
    }

    /// Return the number of non-expired entries currently in the store.
    pub fn len(&self) -> usize {
        let now = Instant::now();
        let map = self.inner.read().unwrap();
        map.values().filter(|e| !e.is_expired(now)).count()
    }

    /// Return `true` if the store has no non-expired entries.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl Store for MemoryStore {
    fn get(&self, key: &str) -> StoreFuture<'_, Result<Option<Vec<u8>>, StoreError>> {
        let key = key.to_string();
        Box::pin(async move {
            let now = Instant::now();
            {
                let map = self
                    .inner
                    .read()
                    .map_err(|_| StoreError("store lock poisoned".to_string()))?;
                match map.get(&key) {
                    Some(entry) if !entry.is_expired(now) => return Ok(Some(entry.value.clone())),
                    None => return Ok(None),
                    Some(_) => {} // expired; fall through to remove
                }
            }
            let mut map = self
                .inner
                .write()
                .map_err(|_| StoreError("store lock poisoned".to_string()))?;
            if let Some(entry) = map.get(&key) {
                if entry.is_expired(now) {
                    map.remove(&key);
                } else {
                    return Ok(Some(entry.value.clone()));
                }
            }
            Ok(None)
        })
    }

    fn set(
        &self,
        key: &str,
        val: Vec<u8>,
        ttl: Option<Duration>,
    ) -> StoreFuture<'_, Result<(), StoreError>> {
        let key = key.to_string();
        Box::pin(async move {
            let expires_at = ttl.map(|d| Instant::now() + d);
            let mut map = self
                .inner
                .write()
                .map_err(|_| StoreError("store lock poisoned".to_string()))?;
            map.insert(
                key,
                Entry {
                    value: val,
                    expires_at,
                },
            );
            Ok(())
        })
    }

    fn delete(&self, key: &str) -> StoreFuture<'_, Result<(), StoreError>> {
        let key = key.to_string();
        Box::pin(async move {
            let mut map = self
                .inner
                .write()
                .map_err(|_| StoreError("store lock poisoned".to_string()))?;
            map.remove(&key);
            Ok(())
        })
    }

    fn incr(
        &self,
        key: &str,
        delta: i64,
        ttl: Option<Duration>,
    ) -> StoreFuture<'_, Result<i64, StoreError>> {
        let key = key.to_string();
        Box::pin(async move {
            let now = Instant::now();
            let mut map = self
                .inner
                .write()
                .map_err(|_| StoreError("store lock poisoned".to_string()))?;

            let (current, existing_exp) = match map.get(&key) {
                Some(entry) if !entry.is_expired(now) => {
                    let s = std::str::from_utf8(&entry.value)
                        .map_err(|_| StoreError("value is not valid UTF-8 integer".to_string()))?;
                    let n = s
                        .parse::<i64>()
                        .map_err(|_| StoreError(format!("value '{s}' is not a valid i64")))?;
                    (n, entry.expires_at)
                }
                _ => (0, None),
            };

            let next = current
                .checked_add(delta)
                .ok_or_else(|| StoreError("integer overflow in incr".to_string()))?;
            let expires_at = ttl.map(|d| now + d).or(existing_exp);
            map.insert(
                key,
                Entry {
                    value: next.to_string().into_bytes(),
                    expires_at,
                },
            );
            Ok(next)
        })
    }
}
