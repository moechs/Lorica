// Copyright 2026 Rwx-G (Lorica)
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! IP address blocklist for WAF.
//!
//! Supports loading blocklists from plain-text files (one IP per line)
//! such as the [Data-Shield IPv4 Blocklist](https://github.com/duggytuxy/Data-Shield_IPv4_Blocklist).
//! Lookup is O(1) via HashSet. Thread-safe with RwLock for hot-reload.

use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};

use parking_lot::RwLock;
use tracing::info;

/// Default blocklist URL (Data-Shield IPv4 Blocklist - updated every 6 hours).
pub const DEFAULT_BLOCKLIST_URL: &str =
    "https://raw.githubusercontent.com/duggytuxy/Data-Shield_IPv4_Blocklist/refs/heads/main/prod_data-shield_ipv4_blocklist.txt";

/// The shipped blocklist refetch interval, in seconds: six hours, the
/// built-in feed's update cadence. Kept equal to
/// `GlobalSettings::DEFAULT_IP_BLOCKLIST_REFRESH_INTERVAL_S` by a
/// cross-crate test in `lorica-api` (the two crates do not depend on
/// each other). The operator-configurable form arrives through
/// [`IpBlocklist::set_refresh_interval_s`], which the WAF state sync
/// calls with the validated setting.
pub const DEFAULT_REFRESH_INTERVAL_S: u32 = 21_600;

/// Why a fetched list could not be installed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FetchedListRejected {
    /// The source answered with no parseable IP line.
    Empty,
    /// The flag, source or interval moved while the fetch was in
    /// flight; the result belongs to the old configuration.
    ConfigurationChanged,
}

/// Thread-safe IP blocklist with O(1) lookup.
///
/// Backed by a `HashSet<IpAddr>` so both IPv4 and IPv6 are supported.
/// CIDR ranges are not expanded - callers must feed individual host
/// addresses. The `enabled` flag lets the blocklist be toggled at
/// runtime without dropping the loaded set.
pub struct IpBlocklist {
    ips: RwLock<HashSet<IpAddr>>,
    enabled: RwLock<bool>,
    /// The effective fetch source: the built-in feed until an operator
    /// configures one. Lives here, beside `enabled`, so every process
    /// that fetches (single, supervisor, each worker, each follower)
    /// reads the same state-sync path, and the periodic refresh task
    /// picks a source change up without a store handle.
    source_url: RwLock<String>,
    /// Refetch interval in seconds, synced from the validated setting
    /// by the same path. The refresh loop reads it every tick.
    refresh_interval_s: RwLock<u32>,
    /// Follows the configured flag, source and interval. A fetch pins
    /// the generation before its network call and installs only while
    /// it still matches, keeping the configured state authoritative.
    generation: AtomicU64,
}

impl IpBlocklist {
    /// Create an empty blocklist on the built-in source and cadence.
    pub fn new() -> Self {
        Self {
            ips: RwLock::new(HashSet::new()),
            enabled: RwLock::new(false),
            source_url: RwLock::new(DEFAULT_BLOCKLIST_URL.to_string()),
            refresh_interval_s: RwLock::new(DEFAULT_REFRESH_INTERVAL_S),
            generation: AtomicU64::new(0),
        }
    }

    /// The current configuration generation. A fetch captures it
    /// before the network call and passes it back when installing.
    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    /// Set the fetch source from the stored setting. The empty form
    /// (the default, and the reset) resolves to the built-in feed;
    /// anything else is taken as the operator wrote it, trimmed. The
    /// API validates a write and the WAF state sync validates a
    /// stored value, falling back to the built-in feed.
    pub fn set_source_url(&self, stored: &str) {
        self.generation.fetch_add(1, Ordering::AcqRel);
        let trimmed = stored.trim();
        let effective = if trimmed.is_empty() {
            DEFAULT_BLOCKLIST_URL
        } else {
            trimmed
        };
        *self.source_url.write() = effective.to_string();
    }

    /// The effective fetch source URL.
    pub fn source_url(&self) -> String {
        self.source_url.read().clone()
    }

    /// Whether the source is operator-configured rather than built-in.
    pub fn is_custom_source(&self) -> bool {
        *self.source_url.read() != DEFAULT_BLOCKLIST_URL
    }

    /// Set the refetch interval. The writer validates the bounds
    /// (`GlobalSettings::IP_BLOCKLIST_REFRESH_INTERVAL_MIN_S..=MAX_S`)
    /// and the state sync clamps what a store or import left outside
    /// them, so the loop never sleeps on an unvalidated number.
    pub fn set_refresh_interval_s(&self, interval_s: u32) {
        self.generation.fetch_add(1, Ordering::AcqRel);
        *self.refresh_interval_s.write() = interval_s;
    }

    /// The refetch interval in seconds.
    pub fn refresh_interval_s(&self) -> u32 {
        *self.refresh_interval_s.read()
    }

    /// Check if an IP address is blocked. The lookup reads the
    /// canonical form, as the stored entries do: an IPv4-mapped query
    /// hits the IPv4 entry it names.
    pub fn is_blocked(&self, ip: &IpAddr) -> bool {
        if !*self.enabled.read() {
            return false;
        }
        self.ips.read().contains(&ip.to_canonical())
    }

    /// Check if an IP string is blocked (parses the string first).
    pub fn is_blocked_str(&self, ip_str: &str) -> bool {
        if !*self.enabled.read() {
            return false;
        }
        match ip_str.parse::<IpAddr>() {
            Ok(ip) => self.ips.read().contains(&ip.to_canonical()),
            Err(_) => false,
        }
    }

    /// Load IPs from plain text (one IP per line, comments/blanks ignored).
    ///
    /// Replaces any previously loaded entries atomically and enables
    /// the blocklist on success. Lines that fail to parse as `IpAddr`
    /// (including CIDR notation) are skipped silently. Returns the
    /// number of unique IPs loaded.
    pub fn load_from_text(&self, text: &str) -> usize {
        self.generation.fetch_add(1, Ordering::AcqRel);
        let set = parse_ips(text);
        let count = set.len();
        *self.ips.write() = set;
        *self.enabled.write() = true;
        info!(count = count, "IP blocklist loaded");
        count
    }

    /// Load like [`Self::load_from_text`], but require at least one
    /// parseable IP line. A source that answers with an HTML page or
    /// an otherwise empty list is not enforced: `None` leaves the
    /// previous list and the enable flag in place.
    pub fn try_load_from_text(&self, text: &str) -> Option<usize> {
        self.generation.fetch_add(1, Ordering::AcqRel);
        let set = parse_ips(text);
        if set.is_empty() {
            return None;
        }
        let count = set.len();
        *self.ips.write() = set;
        *self.enabled.write() = true;
        info!(count = count, "IP blocklist loaded");
        Some(count)
    }

    /// Install a list fetched under `generation` (the value read just
    /// before the fetch). The configured flag, source and interval
    /// stay authoritative: a response fetched under an earlier
    /// configuration is not installed, and the enforced list keeps
    /// matching the reported state. The check and the swap share the
    /// write lock so a configuration change cannot be overwritten.
    pub fn try_load_fetched_from_text(
        &self,
        text: &str,
        generation: u64,
    ) -> Result<usize, FetchedListRejected> {
        let set = parse_ips(text);
        if set.is_empty() {
            return Err(FetchedListRejected::Empty);
        }
        let mut ips = self.ips.write();
        if self.generation.load(Ordering::Acquire) != generation {
            return Err(FetchedListRejected::ConfigurationChanged);
        }
        let count = set.len();
        *ips = set;
        *self.enabled.write() = true;
        info!(count = count, "IP blocklist loaded");
        Ok(count)
    }

    /// Enable or disable the blocklist.
    pub fn set_enabled(&self, enabled: bool) {
        self.generation.fetch_add(1, Ordering::AcqRel);
        *self.enabled.write() = enabled;
    }

    /// Return whether the blocklist is enabled.
    pub fn is_enabled(&self) -> bool {
        *self.enabled.read()
    }

    /// Return the number of IPs in the blocklist.
    pub fn len(&self) -> usize {
        self.ips.read().len()
    }

    /// Return true if the blocklist is empty.
    pub fn is_empty(&self) -> bool {
        self.ips.read().is_empty()
    }

    /// Clear the blocklist and disable it.
    pub fn clear(&self) {
        self.generation.fetch_add(1, Ordering::AcqRel);
        self.ips.write().clear();
        *self.enabled.write() = false;
    }
}

impl Default for IpBlocklist {
    fn default() -> Self {
        Self::new()
    }
}

/// Parse a plain-text list: one IP per line, `#` comments and blank
/// lines ignored, unparseable lines (including CIDR notation) skipped.
/// Both families load; an IPv4-mapped entry (`::ffff:192.0.2.1`) is
/// stored as the IPv4 address it carries, the same canonical form
/// every client address is resolved to, so a mapped entry in a custom
/// feed matches the client it names.
fn parse_ips(text: &str) -> HashSet<IpAddr> {
    let mut set = HashSet::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Ok(ip) = trimmed.parse::<IpAddr>() {
            set.insert(ip.to_canonical());
        }
    }
    set
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_LIST: &str = "\
1.0.164.165
1.1.179.83
1.2.164.188
# comment line
192.168.1.1

invalid-line
10.0.0.1
";

    #[test]
    fn test_load_from_text() {
        let bl = IpBlocklist::new();
        let count = bl.load_from_text(SAMPLE_LIST);
        assert_eq!(count, 5);
        assert!(bl.is_enabled());
    }

    #[test]
    fn test_is_blocked() {
        let bl = IpBlocklist::new();
        bl.load_from_text(SAMPLE_LIST);
        assert!(bl.is_blocked_str("1.0.164.165"));
        assert!(bl.is_blocked_str("10.0.0.1"));
        assert!(!bl.is_blocked_str("8.8.8.8"));
    }

    #[test]
    fn test_disabled_blocklist_passes_all() {
        let bl = IpBlocklist::new();
        bl.load_from_text(SAMPLE_LIST);
        bl.set_enabled(false);
        assert!(!bl.is_blocked_str("1.0.164.165"));
    }

    #[test]
    fn test_empty_blocklist() {
        let bl = IpBlocklist::new();
        assert!(!bl.is_enabled());
        assert!(!bl.is_blocked_str("1.0.164.165"));
        assert_eq!(bl.len(), 0);
        assert!(bl.is_empty());
    }

    #[test]
    fn test_clear() {
        let bl = IpBlocklist::new();
        bl.load_from_text(SAMPLE_LIST);
        assert_eq!(bl.len(), 5);
        bl.clear();
        assert_eq!(bl.len(), 0);
        assert!(!bl.is_enabled());
    }

    #[test]
    fn test_skips_comments_and_blanks() {
        let bl = IpBlocklist::new();
        let text = "# header\n\n1.2.3.4\n# another comment\n5.6.7.8\n\n";
        let count = bl.load_from_text(text);
        assert_eq!(count, 2);
    }

    #[test]
    fn test_skips_invalid_lines() {
        let bl = IpBlocklist::new();
        let text = "1.2.3.4\nnot-an-ip\n999.999.999.999\n5.6.7.8";
        let count = bl.load_from_text(text);
        assert_eq!(count, 2);
    }

    #[test]
    fn test_ipv6_supported() {
        let bl = IpBlocklist::new();
        let text = "1.2.3.4\n::1\nfe80::1";
        let count = bl.load_from_text(text);
        assert_eq!(count, 3);
        assert!(bl.is_blocked_str("::1"));
    }

    #[test]
    fn test_is_blocked_with_parsed_ip() {
        let bl = IpBlocklist::new();
        bl.load_from_text("192.168.1.1");
        let ip: IpAddr = "192.168.1.1"
            .parse()
            .expect("test setup: literal IP parses");
        assert!(bl.is_blocked(&ip));
    }

    #[test]
    fn test_reload_replaces_list() {
        let bl = IpBlocklist::new();
        bl.load_from_text("1.2.3.4");
        assert!(bl.is_blocked_str("1.2.3.4"));

        bl.load_from_text("5.6.7.8");
        assert!(!bl.is_blocked_str("1.2.3.4"));
        assert!(bl.is_blocked_str("5.6.7.8"));
    }

    #[test]
    fn test_cidr_entries_are_skipped() {
        // CIDR notation is not supported; entries like "10.0.0.0/8" are skipped
        let bl = IpBlocklist::new();
        let text = "10.0.0.0/8\n192.168.1.1";
        let count = bl.load_from_text(text);
        assert_eq!(count, 1);
        assert!(bl.is_blocked_str("192.168.1.1"));
        assert!(!bl.is_blocked_str("10.0.0.1"));
    }

    #[test]
    fn test_ipv4_and_ipv6_mixed() {
        let bl = IpBlocklist::new();
        let text = "192.168.1.1\n::1\nfe80::1\n10.0.0.1\n2001:db8::1";
        let count = bl.load_from_text(text);
        assert_eq!(count, 5);
        assert!(bl.is_blocked_str("192.168.1.1"));
        assert!(bl.is_blocked_str("10.0.0.1"));
        assert!(bl.is_blocked_str("::1"));
        assert!(bl.is_blocked_str("fe80::1"));
        assert!(bl.is_blocked_str("2001:db8::1"));
    }

    #[test]
    fn test_lookup_miss() {
        let bl = IpBlocklist::new();
        bl.load_from_text("1.2.3.4\n5.6.7.8");
        assert!(!bl.is_blocked_str("9.9.9.9"));
        assert!(!bl.is_blocked_str("255.255.255.255"));
        assert!(!bl.is_blocked_str("::2"));
    }

    #[test]
    fn test_enable_disable_toggle() {
        let bl = IpBlocklist::new();
        bl.load_from_text("1.2.3.4");
        assert!(bl.is_enabled());
        assert!(bl.is_blocked_str("1.2.3.4"));

        bl.set_enabled(false);
        assert!(!bl.is_enabled());
        assert!(!bl.is_blocked_str("1.2.3.4"));

        bl.set_enabled(true);
        assert!(bl.is_enabled());
        assert!(bl.is_blocked_str("1.2.3.4"));
    }

    #[test]
    fn test_empty_blocklist_not_enabled() {
        let bl = IpBlocklist::new();
        assert!(!bl.is_enabled());
        assert_eq!(bl.len(), 0);
        assert!(bl.is_empty());
        assert!(!bl.is_blocked_str("1.2.3.4"));
        // IpAddr lookup should also return false
        let ip: IpAddr = "1.2.3.4".parse().expect("test setup: literal IP parses");
        assert!(!bl.is_blocked(&ip));
    }

    #[test]
    fn test_invalid_entries_skipped_gracefully() {
        let bl = IpBlocklist::new();
        let text = "not-an-ip\n999.999.999.999\nabc::xyz\n1.2.3.4\nhello world";
        let count = bl.load_from_text(text);
        assert_eq!(count, 1);
        assert!(bl.is_blocked_str("1.2.3.4"));
    }

    #[test]
    fn test_large_list_performance() {
        let bl = IpBlocklist::new();
        // Generate 100k IPs
        let mut text = String::new();
        for i in 0..100u32 {
            for j in 0..255u32 {
                for k in 0..4u32 {
                    text.push_str(&format!("{i}.{j}.{k}.1\n"));
                }
            }
        }
        let count = bl.load_from_text(&text);
        assert!(count > 90_000);

        // The claim is that a lookup does not grow with the list. An
        // absolute bound measured the machine instead: a loaded CI runner
        // in a debug build crossed 1000 ns on a correct implementation.
        // So the large list is timed against a one-entry list, side by
        // side on the same machine, and only a lookup that scales with
        // the list (a linear scan is ~100 000 times slower) fails.
        let small = IpBlocklist::new();
        small.load_from_text("50.128.2.1\n");
        let per_lookup = |list: &IpBlocklist| {
            (0..5)
                .map(|_| {
                    let start = std::time::Instant::now();
                    for _ in 0..10_000 {
                        std::hint::black_box(list.is_blocked_str("50.128.2.1"));
                    }
                    start.elapsed().as_nanos() / 10_000
                })
                .min()
                .expect("five rounds")
                .max(1)
        };
        let small_ns = per_lookup(&small);
        let large_ns = per_lookup(&bl);
        assert!(
            large_ns < small_ns * 50,
            "lookup scales with the list: {large_ns}ns on 100k entries against {small_ns}ns on one"
        );
    }

    #[test]
    fn a_new_blocklist_rides_the_built_in_source_and_cadence() {
        let bl = IpBlocklist::new();
        assert_eq!(bl.source_url(), DEFAULT_BLOCKLIST_URL);
        assert!(!bl.is_custom_source());
        assert_eq!(bl.refresh_interval_s(), DEFAULT_REFRESH_INTERVAL_S);
    }

    #[test]
    fn the_source_setting_resolves_the_empty_form_to_the_built_in_feed() {
        let bl = IpBlocklist::new();
        bl.set_source_url("http://mirror.internal/list.txt");
        assert_eq!(bl.source_url(), "http://mirror.internal/list.txt");
        assert!(bl.is_custom_source());

        // The reset forms: empty, whitespace-only, and the built-in URL
        // itself all read as not custom.
        for reset in ["", "   ", DEFAULT_BLOCKLIST_URL] {
            bl.set_source_url(reset);
            assert_eq!(bl.source_url(), DEFAULT_BLOCKLIST_URL, "{reset:?}");
            assert!(!bl.is_custom_source(), "{reset:?}");
        }
    }

    #[test]
    fn the_source_is_trimmed_as_the_operator_wrote_it() {
        let bl = IpBlocklist::new();
        bl.set_source_url("  https://example.com/list.txt  ");
        assert_eq!(bl.source_url(), "https://example.com/list.txt");
    }

    #[test]
    fn the_refresh_interval_is_settable_and_readable() {
        let bl = IpBlocklist::new();
        bl.set_refresh_interval_s(3600);
        assert_eq!(bl.refresh_interval_s(), 3600);
    }

    #[test]
    fn try_load_refuses_an_empty_parse_and_keeps_the_previous_list() {
        let bl = IpBlocklist::new();
        bl.load_from_text("1.2.3.4\n5.6.7.8");

        // An HTML error page, a comment-only file, garbage: all parse
        // to nothing, and none may replace what is enforced.
        for bad in [
            "<html><body>404 not found</body></html>",
            "# only comments\n\n",
            "not-an-ip\n999.999.999.999\n10.0.0.0/8",
            "",
        ] {
            assert_eq!(bl.try_load_from_text(bad), None, "{bad:?}");
            assert_eq!(bl.len(), 2);
            assert!(bl.is_enabled());
            assert!(bl.is_blocked_str("1.2.3.4"));
        }

        // A good load still replaces atomically.
        assert_eq!(bl.try_load_from_text("9.9.9.9"), Some(1));
        assert!(!bl.is_blocked_str("1.2.3.4"));
        assert!(bl.is_blocked_str("9.9.9.9"));
    }

    #[test]
    fn try_load_on_a_fresh_blocklist_enables_it_like_load_does() {
        let bl = IpBlocklist::new();
        assert!(!bl.is_enabled());
        assert_eq!(bl.try_load_from_text("1.2.3.4"), Some(1));
        assert!(bl.is_enabled());
        assert!(bl.is_blocked_str("1.2.3.4"));
    }

    #[test]
    fn try_load_carries_ipv6_and_mixed_lists() {
        let bl = IpBlocklist::new();
        assert_eq!(
            bl.try_load_from_text("2001:db8::1\n2001:db8::2\n# v6 only\n"),
            Some(2)
        );
        assert!(bl.is_blocked_str("2001:db8::1"));
        assert!(bl.is_blocked_str("2001:db8::2"));
        assert!(!bl.is_blocked_str("192.0.2.1"));

        assert_eq!(
            bl.try_load_from_text("192.0.2.1\n2001:db8::1\nfe80::1\n10.0.0.1\n"),
            Some(4)
        );
        assert!(bl.is_blocked_str("192.0.2.1"));
        assert!(bl.is_blocked_str("2001:db8::1"));
        assert!(bl.is_blocked_str("fe80::1"));
        assert!(bl.is_blocked_str("10.0.0.1"));
    }

    #[test]
    fn an_ipv4_mapped_entry_is_stored_as_the_ipv4_it_carries() {
        let bl = IpBlocklist::new();
        // A custom feed may carry the mapped form; every client address
        // is resolved to its canonical form, so the entry must be too,
        // or it would never match the client it names.
        assert_eq!(
            bl.try_load_from_text("::ffff:192.0.2.10\n2001:db8::1\n"),
            Some(2)
        );
        assert!(bl.is_blocked_str("192.0.2.10"));
        assert!(bl.is_blocked_str("2001:db8::1"));
        let v4: IpAddr = "192.0.2.10".parse().expect("literal IP parses");
        assert!(bl.is_blocked(&v4));
        // The lookup canonicalizes too, so the mapped spelling of the
        // same address hits the same entry from either side.
        assert!(bl.is_blocked_str("::ffff:192.0.2.10"));
        let mapped: IpAddr = "::ffff:192.0.2.10".parse().expect("literal IP parses");
        assert!(bl.is_blocked(&mapped));
    }

    #[test]
    fn try_load_refuses_a_list_of_only_unparseable_ipv6() {
        let bl = IpBlocklist::new();
        bl.load_from_text("2001:db8::1");
        assert_eq!(bl.try_load_from_text("2001:db8:::1\nfe80::1%eth0\n"), None);
        assert_eq!(bl.len(), 1);
        assert!(bl.is_blocked_str("2001:db8::1"));
    }

    #[test]
    fn a_fetch_installs_only_under_the_configuration_it_started_with() {
        let bl = IpBlocklist::new();
        bl.set_enabled(true);
        bl.try_load_from_text("1.2.3.4").expect("setup: load");

        // The configured flag wins: a response fetched while the list
        // was enabled is not installed after a disable.
        let generation = bl.generation();
        bl.set_enabled(false);
        assert_eq!(
            bl.try_load_fetched_from_text("5.6.7.8", generation),
            Err(FetchedListRejected::ConfigurationChanged)
        );
        assert!(!bl.is_enabled());
        assert_eq!(bl.len(), 1);
        bl.set_enabled(true);
        assert!(bl.is_blocked_str("1.2.3.4"));
        assert!(!bl.is_blocked_str("5.6.7.8"));

        // A source move keeps the new source authoritative for the
        // list that is enforced.
        let generation = bl.generation();
        bl.set_source_url("http://mirror.internal/list.txt");
        assert_eq!(
            bl.try_load_fetched_from_text("5.6.7.8", generation),
            Err(FetchedListRejected::ConfigurationChanged)
        );

        // An unchanged configuration installs normally; an empty parse
        // is reported separately from a superseded fetch.
        let generation = bl.generation();
        assert_eq!(bl.try_load_fetched_from_text("5.6.7.8", generation), Ok(1));
        assert!(bl.is_blocked_str("5.6.7.8"));
        let generation = bl.generation();
        assert_eq!(
            bl.try_load_fetched_from_text("<html>404</html>", generation),
            Err(FetchedListRejected::Empty)
        );
        assert!(bl.is_blocked_str("5.6.7.8"));
    }
}
