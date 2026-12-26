//! Canonical wireless encryption-mode names and classification helpers.
//!
//! User-facing configuration uses descriptive names:
//!   wpa2-psk, wpa2-enterprise, wpa3-enterprise, wpa3-sae, open,
//!   enhanced-open.
//! Legacy OpenWrt-style tokens (psk2, wpa2, wpa3, sae, public, owe) are
//! accepted on input and canonicalized to these names.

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
pub fn canonical(input: &str) -> Option<&'static str> {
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

/// OWE transition pair: one visible open BSS plus one hidden OWE BSS.
pub fn is_transition(enc: &str) -> bool {
    lower(enc) == "open+enhanced-open"
}

fn lower(enc: &str) -> String {
    enc.to_ascii_lowercase()
}

/// Open / unencrypted BSS (no WPA/RSN, no pairwise key).
pub fn is_open(enc: &str) -> bool {
    matches!(lower(enc).as_str(), "open" | "public" | "none")
}

/// Opportunistic Wireless Encryption (OWE): encrypted public network.
pub fn is_owe(enc: &str) -> bool {
    let e = lower(enc);
    e == "enhanced-open" || e.contains("owe")
}

pub fn is_sae(enc: &str) -> bool {
    lower(enc).contains("sae")
}

/// WPA2/WPA3 Personal PSK (excludes SAE and enterprise profiles).
pub fn is_psk(enc: &str) -> bool {
    let e = lower(enc);
    e.contains("psk") && !e.contains("eap") && !e.contains("enterprise") && !e.contains("sae")
}

/// 802.1X / WPA-Enterprise (WPA2, WPA3, mixed enterprise).
pub fn is_enterprise(enc: &str) -> bool {
    let e = lower(enc);
    if e.contains("enterprise") || e.contains("eap") {
        return true;
    }
    (e.contains("wpa2") || e.contains("wpa3"))
        && !e.contains("psk")
        && !e.contains("sae")
        && !e.contains("owe")
        && !is_open(enc)
}

pub fn is_wpa3(enc: &str) -> bool {
    lower(enc).contains("wpa3")
}

/// PMF (802.11w) is required for WPA3, SAE and OWE.
pub fn pmf_required(enc: &str) -> bool {
    is_sae(enc) || is_owe(enc) || is_wpa3(enc)
}

/// Profiles that advertise both CCMP and GCMP pairwise ciphers.
pub fn ccmp_gcmp_pairwise(enc: &str) -> bool {
    pmf_required(enc)
}

/// 802.11r FT is available for PSK, SAE and enterprise, not for open/OWE.
pub fn supports_ft(enc: &str) -> bool {
    !is_open(enc) && !is_owe(enc) && !is_transition(enc)
}

/// Enterprise profiles participate in controller OKC PMKSA distribution.
pub fn supports_okc(enc: &str) -> bool {
    is_enterprise(enc)
}

pub fn is_mixed_sae(enc: &str) -> bool {
    is_sae(enc) && lower(enc).contains("mixed")
}

pub fn is_mixed_enterprise(enc: &str) -> bool {
    let e = lower(enc);
    e.contains("wpa3-mixed") || e.contains("eap-eap2")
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
