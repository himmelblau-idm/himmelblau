/*
   Unix Azure Entra ID implementation
   Copyright (C) David Mulder <dmulder@samba.org> 2025

   This program is free software; you can redistribute it and/or modify
   it under the terms of the GNU General Public License as published by
   the Free Software Foundation; either version 3 of the License, or
   (at your option) any later version.

   This program is distributed in the hope that it will be useful,
   but WITHOUT ANY WARRANTY; without even the implied warranty of
   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
   GNU General Public License for more details.

   You should have received a copy of the GNU General Public License
   along with this program.  If not, see <http://www.gnu.org/licenses/>.
*/
use std::path::Path;

use crate::{
    constants::{DEFAULT_HELLO_PIN_MIN_LEN, POLICY_CACHE},
    policy_cache::{PolicyCache, PolicyValue},
};

/// Composition of an enrolled Hello PIN (stored for compliance reporting; never the PIN itself).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PinComposition {
    pub length: u32,
    pub digits: u32,
    pub lowercase: u32,
    pub uppercase: u32,
    pub symbols: u32,
}

const ENROLLED_PIN_COMPOSITION_KEY: &str = "hello_pin_enrolled_composition";

/// Account-scoped policy-cache key. Hello keys are namespaced by the same lowercase id.
pub fn enrolled_pin_composition_key(account_id: &str) -> String {
    format!(
        "{ENROLLED_PIN_COMPOSITION_KEY}/{}",
        account_id.to_lowercase()
    )
}

/// Daemon decision for one account's composition cache.
///
/// `Record` stores character-class counts only. The PIN itself is never stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HelloPinCompositionNote {
    Unchanged,
    Record(PinComposition),
    Clear,
}

/// Note for a PIN the daemon has checked.
///
/// A prompt, an existing PAM authtok, and try-unseal all use this path.
/// A rejected PIN does not change the cache.
pub(crate) fn note_for_checked_pin(verified: bool, pin: &str) -> HelloPinCompositionNote {
    if verified {
        HelloPinCompositionNote::Record(pin_composition(pin))
    } else {
        HelloPinCompositionNote::Unchanged
    }
}

pub(crate) fn note_for_deleted_hello_keys() -> HelloPinCompositionNote {
    HelloPinCompositionNote::Clear
}

/// `(actual_value, compliance_state)` for one Intune password-policy metric.
pub fn password_policy_measurement(actual: Option<u32>, minimum: u32) -> (String, &'static str) {
    match actual {
        Some(actual) => {
            let state = if actual >= minimum {
                "Compliant"
            } else {
                "NonCompliant"
            };
            (actual.to_string(), state)
        }
        None => ("unknown".to_string(), "NonCompliant"),
    }
}

pub fn pin_composition(pin: &str) -> PinComposition {
    PinComposition {
        length: pin.chars().count() as u32,
        digits: pin.chars().filter(|c| c.is_ascii_digit()).count() as u32,
        lowercase: pin.chars().filter(|c| c.is_ascii_lowercase()).count() as u32,
        uppercase: pin.chars().filter(|c| c.is_ascii_uppercase()).count() as u32,
        symbols: pin.chars().filter(|c| !(c.is_ascii_alphanumeric())).count() as u32,
    }
}

fn composition_to_policy_value(comp: PinComposition) -> PolicyValue {
    PolicyValue::Text(format!(
        "{}:{}:{}:{}:{}",
        comp.length, comp.digits, comp.lowercase, comp.uppercase, comp.symbols
    ))
}

fn parse_enrolled_composition(value: &PolicyValue) -> Option<PinComposition> {
    let PolicyValue::Text(raw) = value else {
        return None;
    };
    let mut parts = raw.split(':');
    let length = parts.next()?.parse().ok()?;
    let digits = parts.next()?.parse().ok()?;
    let lowercase = parts.next()?.parse().ok()?;
    let uppercase = parts.next()?.parse().ok()?;
    let symbols = parts.next()?.parse().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some(PinComposition {
        length,
        digits,
        lowercase,
        uppercase,
        symbols,
    })
}

trait HelloPinCompositionStore {
    fn write_composition(
        &mut self,
        account_id: &str,
        composition: PinComposition,
    ) -> Result<(), String>;
    fn remove_composition(&mut self, account_id: &str) -> Result<(), String>;
    fn read_composition(&self, account_id: &str) -> Result<Option<PinComposition>, String>;
}

/// Apply `note` only after the keystore transaction that verified or changed the credential commits.
fn persist_committed_note<S: HelloPinCompositionStore>(
    store: &mut S,
    account_id: &str,
    note: HelloPinCompositionNote,
    credential_state_committed: bool,
) -> Result<(), String> {
    if !credential_state_committed {
        return Ok(());
    }
    match note {
        HelloPinCompositionNote::Unchanged => Ok(()),
        HelloPinCompositionNote::Record(composition) => {
            store.write_composition(account_id, composition)
        }
        HelloPinCompositionNote::Clear => store.remove_composition(account_id),
    }
}

struct PolicyCacheCompositionStore {
    cache: PolicyCache,
}

impl PolicyCacheCompositionStore {
    fn open(writable: bool) -> Result<Self, String> {
        PolicyCache::new(POLICY_CACHE, writable)
            .map(|cache| Self { cache })
            .map_err(|_| "Failed to open policy cache.".to_string())
    }
}

impl HelloPinCompositionStore for PolicyCacheCompositionStore {
    fn write_composition(
        &mut self,
        account_id: &str,
        composition: PinComposition,
    ) -> Result<(), String> {
        self.cache
            .set(
                &enrolled_pin_composition_key(account_id),
                &composition_to_policy_value(composition),
            )
            .map_err(|_| "Failed to store enrolled Hello PIN composition.".to_string())
    }

    fn remove_composition(&mut self, account_id: &str) -> Result<(), String> {
        self.cache
            .remove(&enrolled_pin_composition_key(account_id))
            .map_err(|_| "Failed to clear enrolled Hello PIN composition.".to_string())
    }

    fn read_composition(&self, account_id: &str) -> Result<Option<PinComposition>, String> {
        Ok(self
            .cache
            .get(&enrolled_pin_composition_key(account_id))
            .as_ref()
            .and_then(parse_enrolled_composition))
    }
}

/// Persist a daemon note after credential state has committed.
///
/// The policy cache still accepts writes only from real UID 0. A non-root caller
/// gets `Ok(())` and leaves the file unchanged.
pub(crate) fn persist_committed_hello_pin_note(
    account_id: &str,
    note: HelloPinCompositionNote,
    credential_state_committed: bool,
) -> Result<(), String> {
    if !credential_state_committed || matches!(note, HelloPinCompositionNote::Unchanged) {
        return Ok(());
    }
    let mut store = PolicyCacheCompositionStore::open(true)?;
    persist_committed_note(&mut store, account_id, note, true)
}

/// Remove every account's composition entry after Hello keys are wiped.
pub(crate) fn clear_all_enrolled_pin_compositions() -> Result<(), String> {
    if !Path::new(POLICY_CACHE).exists() {
        return Ok(());
    }
    let store = PolicyCacheCompositionStore::open(true)?;
    store
        .cache
        .remove_prefix(ENROLLED_PIN_COMPOSITION_KEY)
        .map_err(|_| "Failed to clear enrolled Hello PIN composition.".to_string())
}

/// Recorded Hello PIN composition for `account_id`, if any.
pub fn enrolled_pin_composition(account_id: &str) -> Result<Option<PinComposition>, String> {
    let store = PolicyCacheCompositionStore::open(false)?;
    store.read_composition(account_id)
}

/// Returns true if the provided PIN is too simple (constant delta pattern)
/// and should be disallowed, per Hello PIN rules.
/// Only numeric PINs are supported (non-digit PINs will return false).
pub fn is_simple_pin(pin: &str) -> bool {
    // Short pins are considered "simple"
    if pin.len() < DEFAULT_HELLO_PIN_MIN_LEN {
        return true;
    }

    // Non-numeric pins are not considered "simple". Convert to digits and
    // return false if any character isn't a digit
    let digits: Vec<u8> = match pin
        .chars()
        .map(|c| c.to_digit(10).map(|d| d as u8))
        .collect::<Option<Vec<u8>>>()
    {
        Some(d) => d,
        None => return false,
    };

    let deltas: Vec<u8> = digits
        .windows(2)
        .map(|pair| (10 + pair[1] - pair[0]) % 10)
        .collect();

    // Check if all deltas are equal
    deltas.windows(2).all(|w| w[0] == w[1])
}

pub fn meets_intune_pin_policy(pin: &str) -> Result<(), String> {
    let policy_cache = PolicyCache::new(POLICY_CACHE, false)
        .map_err(|_| "Failed to load policy cache.".to_string())?;

    let PinComposition {
        length,
        digits: count_digits,
        lowercase: count_lower,
        uppercase: count_upper,
        symbols: count_symbols,
    } = pin_composition(pin);

    macro_rules! check_policy {
        ($key:expr, $actual:expr, $label:expr) => {
            if let Some(PolicyValue::Int(min)) = policy_cache.get($key) {
                if $actual < min {
                    return Err(format!(
                        "PIN is not compliant with administrator policy: must contain at least {} {} character{}.",
                        min, $label, if min == 1 { "" } else { "s" }
                    ));
                }
            }
        };
    }

    check_policy!("linux_passwordpolicy_minimumlength", length, "total");
    check_policy!("linux_passwordpolicy_minimumdigits", count_digits, "digit");
    check_policy!(
        "linux_passwordpolicy_minimumlowercase",
        count_lower,
        "lowercase"
    );
    check_policy!(
        "linux_passwordpolicy_minimumuppercase",
        count_upper,
        "uppercase"
    );
    check_policy!(
        "linux_passwordpolicy_minimumsymbols",
        count_symbols,
        "symbol"
    );

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_simple_pins() {
        assert!(is_simple_pin("111111")); // delta 0
        assert!(is_simple_pin("123456")); // delta 1
        assert!(is_simple_pin("135791")); // delta 2
        assert!(is_simple_pin("963074")); // delta 7
        assert!(is_simple_pin("159371")); // delta 4
        assert!(is_simple_pin("703692")); // delta 3
        assert!(is_simple_pin("")); // too short
        assert!(is_simple_pin("1")); // too short
        assert!(is_simple_pin("abcx")); // too short
    }

    #[test]
    fn pin_composition_counts_mixed_pin() {
        let comp = pin_composition("Ab1!2345");
        assert_eq!(comp.length, 8);
        assert_eq!(comp.digits, 5);
        assert_eq!(comp.lowercase, 1);
        assert_eq!(comp.uppercase, 1);
        assert_eq!(comp.symbols, 1);
    }

    #[test]
    fn test_complex_pins() {
        assert!(!is_simple_pin("123451")); // delta (1,1,1,1,6)
        assert!(!is_simple_pin("187265")); // delta (7,9,5,4,9)
        assert!(!is_simple_pin("abcxyz")); // non-digit
        assert!(!is_simple_pin("12a456")); // mixed input
        assert!(!is_simple_pin("432187")); // delta (9,9,9,7,9)
    }

    use std::collections::HashMap;

    #[derive(Default)]
    struct MemoryCompositionStore {
        entries: HashMap<String, PinComposition>,
    }

    impl super::HelloPinCompositionStore for MemoryCompositionStore {
        fn write_composition(
            &mut self,
            account_id: &str,
            composition: PinComposition,
        ) -> Result<(), String> {
            self.entries
                .insert(enrolled_pin_composition_key(account_id), composition);
            Ok(())
        }

        fn remove_composition(&mut self, account_id: &str) -> Result<(), String> {
            self.entries
                .remove(&enrolled_pin_composition_key(account_id));
            Ok(())
        }

        fn read_composition(&self, account_id: &str) -> Result<Option<PinComposition>, String> {
            Ok(self
                .entries
                .get(&enrolled_pin_composition_key(account_id))
                .copied())
        }
    }

    fn apply(
        store: &mut MemoryCompositionStore,
        account_id: &str,
        note: HelloPinCompositionNote,
        committed: bool,
    ) {
        assert!(super::persist_committed_note(store, account_id, note, committed).is_ok());
    }

    fn length_state(
        store: &MemoryCompositionStore,
        account_id: &str,
        minimum: u32,
    ) -> (String, &'static str) {
        let actual = store
            .read_composition(account_id)
            .ok()
            .flatten()
            .map(|composition| composition.length);
        password_policy_measurement(actual, minimum)
    }

    #[test]
    fn failed_attempt_does_not_mark_a_noncompliant_pin_compliant() {
        let mut store = MemoryCompositionStore::default();
        let account = "user@example.com";
        apply(
            &mut store,
            account,
            note_for_checked_pin(true, "123456"),
            true,
        );

        // Policy-compliant input that the daemon rejects must not replace the enrolled PIN.
        let rejected = note_for_checked_pin(false, "Abcdefghij1!");
        assert_eq!(rejected, HelloPinCompositionNote::Unchanged);
        apply(&mut store, account, rejected, true);

        let (actual, state) = length_state(&store, account, 10);
        assert_eq!(actual, "6");
        assert_eq!(state, "NonCompliant");

        let mut empty = MemoryCompositionStore::default();
        apply(
            &mut empty,
            account,
            note_for_checked_pin(false, "Abcdefghij1!"),
            true,
        );
        let (actual, state) = length_state(&empty, account, 10);
        assert_eq!(actual, "unknown");
        assert_eq!(state, "NonCompliant");
    }

    #[test]
    fn accounts_do_not_clobber_each_others_composition() {
        let mut store = MemoryCompositionStore::default();
        apply(
            &mut store,
            "Alice@Example.com",
            note_for_checked_pin(true, "123456"),
            true,
        );
        apply(
            &mut store,
            "bob@example.com",
            note_for_checked_pin(true, "Abcdefghij1!"),
            true,
        );

        assert_ne!(
            enrolled_pin_composition_key("Alice@Example.com"),
            enrolled_pin_composition_key("bob@example.com")
        );
        assert_eq!(
            enrolled_pin_composition_key("Alice@Example.com"),
            enrolled_pin_composition_key("alice@example.com")
        );
        let (alice, _) = length_state(&store, "alice@example.com", 10);
        let (bob, bob_state) = length_state(&store, "Bob@Example.com", 10);
        assert_eq!(alice, "6");
        assert_eq!(bob, "12");
        assert_eq!(bob_state, "Compliant");
    }

    #[test]
    fn change_and_delete_replace_or_clear_account_composition() {
        let mut store = MemoryCompositionStore::default();
        let account = "user@example.com";
        apply(
            &mut store,
            account,
            note_for_checked_pin(true, "123456"),
            true,
        );

        // Replacement and deletion apply only once credential state commits.
        apply(
            &mut store,
            account,
            note_for_checked_pin(true, "Abcdefghij1!"),
            false,
        );
        assert_eq!(length_state(&store, account, 10).0, "6");
        apply(
            &mut store,
            account,
            note_for_checked_pin(true, "Abcdefghij1!"),
            true,
        );
        assert_eq!(length_state(&store, account, 10).0, "12");

        apply(&mut store, account, note_for_deleted_hello_keys(), false);
        assert_eq!(length_state(&store, account, 10).0, "12");
        apply(&mut store, account, note_for_deleted_hello_keys(), true);
        let (actual, state) = length_state(&store, account, 10);
        assert_eq!(actual, "unknown");
        assert_eq!(state, "NonCompliant");
        assert!(store.read_composition(account).ok().flatten().is_none());
    }

    #[test]
    fn existing_authtok_records_only_after_successful_verification() {
        let mut store = MemoryCompositionStore::default();
        let account = "user@example.com";
        let pin = "Abcdefghij1!";

        // The unprivileged client used to skip an existing authtok. Both origins
        // now wait for the same daemon verification result.
        apply(&mut store, account, note_for_checked_pin(false, pin), true);
        assert!(store.read_composition(account).ok().flatten().is_none());

        apply(&mut store, account, note_for_checked_pin(true, pin), true);
        let stored = store.read_composition(account).ok().flatten();
        assert_eq!(stored, Some(pin_composition(pin)));
        match composition_to_policy_value(pin_composition(pin)) {
            PolicyValue::Text(encoded) => {
                assert!(!encoded.contains(pin));
                assert_eq!(encoded, "12:1:9:1:1");
            }
            PolicyValue::Int(_) => assert!(false, "composition is stored as text metrics"),
        }
    }

    #[test]
    fn enrollment_is_not_cached_before_credential_commit() {
        let mut store = MemoryCompositionStore::default();
        let account = "user@example.com";
        apply(
            &mut store,
            account,
            note_for_checked_pin(true, "Abcdefghij1!"),
            false,
        );
        assert!(store.read_composition(account).ok().flatten().is_none());
        let (actual, state) = length_state(&store, account, 10);
        assert_eq!(actual, "unknown");
        assert_eq!(state, "NonCompliant");
    }

    #[test]
    fn non_root_policy_cache_write_does_not_persist_or_loosen_mode() {
        use std::fs;
        use std::os::unix::fs::PermissionsExt;

        let path = std::env::temp_dir().join(format!(
            "himmelblau-pin-composition-{}-{}.db",
            std::process::id(),
            "non-root"
        ));
        let _ = fs::remove_file(&path);
        let created = rusqlite::Connection::open(&path).and_then(|conn| {
            conn.execute_batch(
                "CREATE TABLE policies (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL,
                    is_number INTEGER NOT NULL
                );",
            )
        });
        assert!(created.is_ok(), "test policy cache should be created");
        assert!(fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).is_ok());

        let cache = match super::PolicyCache::new(path.to_str().unwrap_or_default(), true) {
            Ok(cache) => cache,
            Err(err) => {
                let _ = fs::remove_file(&path);
                panic!("open policy cache: {err}");
            }
        };
        let write = cache.set(
            "hello_pin_enrolled_composition/user@example.com",
            &PolicyValue::Text("12:1:9:1:1".to_string()),
        );
        assert!(write.is_ok());
        drop(cache);

        let mode = fs::metadata(&path)
            .map(|metadata| metadata.permissions().mode() & 0o777)
            .unwrap_or(0);
        assert_eq!(mode, 0o644);

        let persisted = rusqlite::Connection::open(&path).and_then(|conn| {
            conn.query_row(
                "SELECT value FROM policies WHERE key = ?1",
                ["hello_pin_enrolled_composition/user@example.com"],
                |row| row.get::<_, String>(0),
            )
        });
        if unsafe { libc::geteuid() } == 0 {
            assert_eq!(persisted.ok().as_deref(), Some("12:1:9:1:1"));
        } else {
            assert!(persisted.is_err());
        }
        let _ = fs::remove_file(&path);
    }
}
