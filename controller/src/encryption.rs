//! Canonical wireless encryption-mode names and classification helpers.
//!
//! User-facing configuration uses descriptive names:
//!   wpa2-psk, wpa2-enterprise, wpa3-enterprise, wpa3-sae, open,
//!   enhanced-open.
//! Legacy OpenWrt-style tokens (psk2, wpa2, wpa3, sae, public, owe) are
//! accepted on input and canonicalized to these names.
//!
//! Protocol references: 802.11-2020 §9.4.2.24 (RSN element/AKM/cipher
//! selectors), §12.5 (RSNA cryptographic encapsulation), §12.7.1 (key
//! hierarchy), and §12.7.6 (RSNA key management/PMF).

pub const MODES: &[&str] = &[
    "wpa2-psk",
    "wpa2-enterprise",
    "wpa3-enterprise",
    "wpa3-sae",
    "open",
    "enhanced-open",
    "open+enhanced-open",
];

/// Canonicalize a configured encryption token. Returns None for unknown
/// values so configuration validation can reject them with a clear message.
#[must_use] pub fn canonical(input: &str) -> Option<&'static str> {
    match input.trim().to_ascii_lowercase().as_str() {
        "wpa2-psk" | "psk2" => Some("wpa2-psk"),
        "wpa2-enterprise" | "wpa2" => Some("wpa2-enterprise"),
        "wpa3-enterprise" | "wpa3" => Some("wpa3-enterprise"),
        "wpa3-sae" | "sae" => Some("wpa3-sae"),
        "open" | "public" | "none" => Some("open"),
        "enhanced-open" | "owe" => Some("enhanced-open"),
        "open+enhanced-open" => Some("open+enhanced-open"),
        _ => None,
    }
}

/// Case-insensitive substring test without allocating a lowercase copy.
pub(crate) fn contains_ci(haystack: &str, needle: &str) -> bool {
    let needle = needle.as_bytes();
    if needle.is_empty() {
        return true;
    }
    haystack
        .as_bytes()
        .windows(needle.len())
        .any(|w| w.eq_ignore_ascii_case(needle))
}

fn eq_ci(haystack: &str, needle: &str) -> bool {
    haystack.as_bytes().eq_ignore_ascii_case(needle.as_bytes())
}

/// OWE transition pair: one visible open BSS plus one hidden OWE BSS.
#[must_use] pub fn is_transition(enc: &str) -> bool {
    eq_ci(enc, "open+enhanced-open")
}

/// Open / unencrypted BSS (no WPA/RSN, no pairwise key).
#[must_use] pub fn is_open(enc: &str) -> bool {
    eq_ci(enc, "open") || eq_ci(enc, "public") || eq_ci(enc, "none")
}

/// Opportunistic Wireless Encryption (OWE): encrypted public network
/// (802.11-2020 §12.11.2/OWE AKM 00-0F-AC:18).
#[must_use] pub fn is_owe(enc: &str) -> bool {
    eq_ci(enc, "enhanced-open") || contains_ci(enc, "owe")
}

#[must_use] pub fn is_sae(enc: &str) -> bool {
    contains_ci(enc, "sae")
}

/// WPA2/WPA3 Personal PSK (excludes SAE and enterprise profiles).
#[must_use] pub fn is_psk(enc: &str) -> bool {
    contains_ci(enc, "psk")
        && !contains_ci(enc, "eap")
        && !contains_ci(enc, "enterprise")
        && !contains_ci(enc, "sae")
}

/// 802.1X / WPA-Enterprise (WPA2, WPA3, mixed enterprise)
/// (802.11-2020 §12.7.6/§12.7.1; 802.1X authentication).
#[must_use] pub fn is_enterprise(enc: &str) -> bool {
    if contains_ci(enc, "enterprise") || contains_ci(enc, "eap") {
        return true;
    }
    (contains_ci(enc, "wpa2") || contains_ci(enc, "wpa3"))
        && !contains_ci(enc, "psk")
        && !contains_ci(enc, "sae")
        && !contains_ci(enc, "owe")
        && !is_open(enc)
}

#[must_use] pub fn is_wpa3(enc: &str) -> bool {
    contains_ci(enc, "wpa3")
}

/// PMF (802.11w) is required for WPA3, SAE and OWE
/// (802.11-2020 §12.7.6 / Protected Management Frames).
#[must_use] pub fn pmf_required(enc: &str) -> bool {
    is_sae(enc) || is_owe(enc) || is_wpa3(enc)
}

/// Profiles that advertise both CCMP and GCMP pairwise ciphers.
#[must_use] pub fn ccmp_gcmp_pairwise(enc: &str) -> bool {
    pmf_required(enc)
}

/// 802.11r FT is available for PSK, SAE and enterprise, not for open/OWE
/// (802.11-2020 §12.7.1.6/§13.4).
#[must_use] pub fn supports_ft(enc: &str) -> bool {
    !is_open(enc) && !is_owe(enc) && !is_transition(enc)
}

/// Enterprise profiles participate in controller OKC PMKSA distribution.
#[must_use] pub fn supports_okc(enc: &str) -> bool {
    is_enterprise(enc)
}

#[must_use] pub fn is_mixed_sae(enc: &str) -> bool {
    is_sae(enc) && contains_ci(enc, "mixed")
}

#[must_use] pub fn is_mixed_enterprise(enc: &str) -> bool {
    contains_ci(enc, "wpa3-mixed") || contains_ci(enc, "eap-eap2")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonicalizes_new_names_and_legacy_aliases() {
        for (input, want) in [
            ("wpa2-psk", "wpa2-psk"),
            ("psk2", "wpa2-psk"),
            ("wpa2-enterprise", "wpa2-enterprise"),
            ("wpa2", "wpa2-enterprise"),
            ("wpa3-enterprise", "wpa3-enterprise"),
            ("wpa3", "wpa3-enterprise"),
            ("wpa3-sae", "wpa3-sae"),
            ("sae", "wpa3-sae"),
            ("open", "open"),
            ("public", "open"),
            ("none", "open"),
            ("enhanced-open", "enhanced-open"),
            ("owe", "enhanced-open"),
            ("open+enhanced-open", "open+enhanced-open"),
        ] {
            assert_eq!(canonical(input), Some(want), "input={input}");
        }
        assert_eq!(canonical("public+owe"), None);
        assert_eq!(canonical("public-owe"), None);
        assert_eq!(canonical("bogus"), None);
        assert_eq!(canonical(""), None);
    }

    #[test]
    fn classification_distinguishes_new_and_legacy_names() {
        for enc in ["wpa2-psk", "psk2"] {
            assert!(is_psk(enc), "{enc}");
            assert!(!is_enterprise(enc), "{enc}");
            assert!(!pmf_required(enc), "{enc}");
            assert!(supports_ft(enc), "{enc}");
        }
        for enc in ["wpa2-enterprise", "wpa2"] {
            assert!(is_enterprise(enc), "{enc}");
            assert!(!is_psk(enc), "{enc}");
            assert!(!is_wpa3(enc), "{enc}");
            assert!(!pmf_required(enc), "{enc}");
            assert!(supports_okc(enc), "{enc}");
        }
        for enc in ["wpa3-enterprise", "wpa3"] {
            assert!(is_enterprise(enc), "{enc}");
            assert!(!is_psk(enc), "{enc}");
            assert!(is_wpa3(enc), "{enc}");
            assert!(pmf_required(enc), "{enc}");
            assert!(ccmp_gcmp_pairwise(enc), "{enc}");
        }
        for enc in ["wpa3-sae", "sae"] {
            assert!(is_sae(enc), "{enc}");
            assert!(!is_enterprise(enc), "{enc}");
            assert!(pmf_required(enc), "{enc}");
            assert!(supports_ft(enc), "{enc}");
        }
        for enc in ["open", "public", "none"] {
            assert!(is_open(enc), "{enc}");
            assert!(!is_psk(enc) && !is_enterprise(enc) && !is_sae(enc) && !is_owe(enc), "{enc}");
            assert!(!pmf_required(enc), "{enc}");
            assert!(!supports_ft(enc), "{enc}");
        }
        for enc in ["enhanced-open", "owe"] {
            assert!(is_owe(enc), "{enc}");
            assert!(!is_open(enc), "{enc}");
            assert!(!is_enterprise(enc) && !is_psk(enc) && !is_sae(enc), "{enc}");
            assert!(pmf_required(enc), "{enc}");
            assert!(!supports_ft(enc), "{enc}");
        }
        assert!(is_transition("open+enhanced-open"));
        assert!(!is_transition("enhanced-open"));
        assert!(!is_transition("open"));
        assert!(!supports_ft("open+enhanced-open"));
        assert!(!is_open("open+enhanced-open"));
        assert!(!is_owe("open+enhanced-open"));
    }
}
