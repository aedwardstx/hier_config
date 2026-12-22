//! Thread-safe, versioned, non-disclosing in-memory [`SecretRegistry`].
//!
//! Tracks decrypted plaintext secrets so log and diagnostic sinks can scrub
//! accidental plaintext leaks in a single pass. [`fmt::Debug`] and
//! [`fmt::Display`] print only the registered secret count and monotonic
//! version—never any secret bytes.

use std::collections::BTreeSet;
use std::fmt;
use std::sync::RwLock;
use std::sync::atomic::{AtomicU64, Ordering};

use super::tokens::{PLAIN_REDACTED_MARKER, is_placeholder};

/// Thread-safe, versioned, non-disclosing registry of active plaintext secrets.
pub struct SecretRegistry {
    version: AtomicU64,
    secrets: RwLock<BTreeSet<String>>,
}

impl SecretRegistry {
    /// Creates an empty [`SecretRegistry`].
    pub const fn new() -> Self {
        Self {
            version: AtomicU64::new(0),
            secrets: RwLock::new(BTreeSet::new()),
        }
    }

    /// Registers a plaintext secret for log/diagnostic scrubbing.
    ///
    /// Empty strings and canonical placeholders are ignored. Increments
    /// [`Self::version`] only when a genuinely new secret is inserted.
    pub fn register(&self, secret: impl Into<String>) {
        let value = secret.into();
        if value.is_empty() || is_placeholder(&value) {
            return;
        }
        if let Ok(mut guard) = self.secrets.write()
            && guard.insert(value)
        {
            self.version.fetch_add(1, Ordering::SeqCst);
        }
    }

    /// Registers an iterator of plaintext secrets in a single write lock.
    pub fn register_many<I, S>(&self, secrets: I)
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        if let Ok(mut guard) = self.secrets.write() {
            let mut inserted = false;
            for item in secrets {
                let value = item.into();
                if !value.is_empty() && !is_placeholder(&value) && guard.insert(value) {
                    inserted = true;
                }
            }
            if inserted {
                self.version.fetch_add(1, Ordering::SeqCst);
            }
        }
    }

    /// Returns the number of unique secrets currently tracked.
    pub fn len(&self) -> usize {
        self.secrets.read().map_or(0, |g| g.len())
    }

    /// Returns `true` when no secrets are registered.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Monotonic version incremented whenever the registry contents change.
    pub fn version(&self) -> u64 {
        self.version.load(Ordering::SeqCst)
    }

    /// Clears all tracked secrets and increments the version.
    pub fn clear(&self) {
        if let Ok(mut guard) = self.secrets.write()
            && !guard.is_empty()
        {
            guard.clear();
            self.version.fetch_add(1, Ordering::SeqCst);
        }
    }

    /// Scrubs every registered plaintext secret from `text`, replacing longest
    /// matches first with `<REDACTED>`.
    pub fn scrub_text(&self, text: &str) -> String {
        let Ok(guard) = self.secrets.read() else {
            return text.to_string();
        };
        if guard.is_empty() {
            return text.to_string();
        }
        let mut ordered: Vec<&str> = guard.iter().map(String::as_str).collect();
        ordered.sort_by_key(|s| std::cmp::Reverse(s.len()));

        let mut out = text.to_string();
        for secret in ordered {
            if out.contains(secret) {
                out = out.replace(secret, PLAIN_REDACTED_MARKER);
            }
        }
        out
    }
}

impl Default for SecretRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for SecretRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretRegistry")
            .field("count", &self.len())
            .field("version", &self.version())
            .finish()
    }
}

impl fmt::Display for SecretRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "SecretRegistry(count={}, version={})",
            self.len(),
            self.version()
        )
    }
}
