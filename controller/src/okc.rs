//! Opportunistic Key Caching (OKC) for AP-handshake BSSes.
//!
//! The controller captures the EAP PMK from RADIUS Access-Accept. For
//! enterprise profiles with OKC enabled, it derives the target-BSS PMKID and
//! preloads the PMKSA entry into floorplan-neighbor APs via the standard
//! hostapd `PMKSA_ADD` control-interface command (the agent runs
//! `hostapd_cli`). A non-11r client roaming to a neighbor can then send the
//! PMKID in its RSN IE and skip 802.1X, going straight to the local 4-way
//! handshake. The AP still owns the PTK/TK; the controller is only the key
//! distributor.
//!
//! Protocol references: 802.11-2020 §12.6.10.3 (cached PMKSAs and RSNA key
//! management), §12.7.1.3 (PMKID derivation), and §12.7.1.6.3/§12.7.1.6.4
//! (FT PMKSA/XXKey hierarchy).

use crate::{StateKey, StateStore};

const PMKSA_PREFIX: &str = "pmksa:";
const PMKSA_TTL_MS: u64 = crate::FT_KEY_LIFETIME_MS;
const PMKSA_EXPIRES_S: u32 = crate::FT_KEY_LIFETIME_S;

#[must_use] pub fn hex_decode(s: &str) -> Option<Vec<u8>> {
    let s = s.trim();
    if s.len() % 2 != 0 {
        return None;
    }
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(s.len() / 2);
    for i in (0..b.len()).step_by(2) {
        let hi = (b[i] as char).to_digit(16)?;
        let lo = (b[i + 1] as char).to_digit(16)?;
        out.push(((hi << 4) | lo) as u8);
    }
    Some(out)
}

fn hex_encode(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        s.push_str(&format!("{x:02x}"));
    }
    s
}

fn parse_mac(s: &str) -> Option<[u8; 6]> {
    let mut out = [0u8; 6];
    let mut n = 0;
    for p in s.split(':') {
        if n >= 6 || p.len() != 2 {
            return None;
        }
        out[n] = u8::from_str_radix(p, 16).ok()?;
        n += 1;
    }
    (n == 6).then_some(out)
}

/// True when the client negotiated an FT AKM on its current association.
/// Used to pick FT PMKSA (`XXKey`, FT AKMP) vs OKC PMKSA (PMK, non-FT AKMP)
/// for AP-authenticated enterprise BSSes: hostapd keeps one PMKSA entry per
/// client/BSS, so the two cannot coexist.
fn client_uses_ft(store: &StateStore, client_s: &str, at: u64) -> bool {
    if store.user_field_bool(client_s, "assoc_ft", "", at).unwrap_or(false) {
        return true;
    }
    let akm = store.user_field_u64(client_s, "assoc_akm", "", at).unwrap_or(0) as u32;
    const FT_MASK: u32 = crate::ft_keys::WPA_KEY_MGMT_FT_IEEE8021X
        | crate::ft_keys::WPA_KEY_MGMT_FT_PSK
        | crate::ft_keys::WPA_KEY_MGMT_FT_SAE;
    akm & FT_MASK != 0
}

/// Hostapd `WPA_KEY_MGMT`_* AKMP value for the profile's enterprise suite.
#[must_use] pub fn akmp_for_encryption(enc: &str) -> u32 {
    use crate::ft_keys::{WPA_KEY_MGMT_IEEE8021X, WPA_KEY_MGMT_IEEE8021X_SHA256, WPA_KEY_MGMT_OWE, WPA_KEY_MGMT_SAE};
    if crate::encryption::is_sae(enc) {
        WPA_KEY_MGMT_SAE
    } else if crate::encryption::is_owe(enc) {
        WPA_KEY_MGMT_OWE
    } else if crate::encryption::is_wpa3(enc)
        || crate::encryption::contains_ci(enc, "eap2")
        || crate::encryption::contains_ci(enc, "sha256")
    {
        WPA_KEY_MGMT_IEEE8021X_SHA256
    } else {
        WPA_KEY_MGMT_IEEE8021X
    }
}

/// Hostapd AKMP bitmask for a keyed-FT PMKSA entry.
#[must_use] pub fn akmp_for_ft(enc: &str) -> u32 {
    use crate::ft_keys::{WPA_KEY_MGMT_FT_IEEE8021X, WPA_KEY_MGMT_FT_PSK, WPA_KEY_MGMT_FT_SAE};
    if crate::encryption::is_sae(enc) {
        WPA_KEY_MGMT_FT_SAE
    } else if crate::encryption::is_psk(enc) {
        WPA_KEY_MGMT_FT_PSK
    } else {
        WPA_KEY_MGMT_FT_IEEE8021X
    }
}

/// PMKID derivation matching hostapd `rsn_pmkid` (SHA-256 for SHA256 AKMs,
/// SHA-1 otherwise; 802.11-2020 §12.7.1.3/§12.7.1.6.3).
#[must_use] pub fn derive_pmkid(pmk: &[u8], aa: &[u8; 6], spa: &[u8; 6], akmp: u32) -> [u8; 16] {
    crate::ft_keys::rsn_pmkid(pmk, aa, spa, akmp)
}

fn is_enterprise(enc: &str) -> bool {
    crate::encryption::is_enterprise(enc)
}

fn lookup_pmk(store: &StateStore, client_s: &str, ssid: &str, at: u64) -> Option<Vec<u8>> {
    let keys = [
        StateKey::Pmk { client: client_s.to_string(), pmkid: ssid.to_string() },
        StateKey::Pmk { client: client_s.to_string(), pmkid: String::new() },
    ];
    for key in keys {
        if let Some(v) = store.get(&key, at) {
            if let Some(pmk) = v.get("pmk").and_then(|x| x.as_str()).and_then(hex_decode) {
                if pmk.len() == 32 {
                    return Some(pmk);
                }
            }
        }
    }
    let mut best: Option<(crate::Version, Vec<u8>)> = None;
    for u in store.pmk_updates_for_client(client_s, at) {
        if let Some(pmk) = u.value.get("pmk").and_then(|x| x.as_str()).and_then(hex_decode) {
            if pmk.len() == 32 {
                let newer = best.as_ref().is_none_or(|(v, _)| u.version > *v);
                if newer {
                    best = Some((u.version.clone(), pmk));
                }
            }
        }
    }
    best.map(|(_, p)| p)
}

fn stage_clear_client(
    store: &StateStore,
    batch: &mut crate::StateBatch<'_>,
    client_s: &str,
    at: u64,
) {
    for key in store.pmksa_keys_for_client(client_s, at) {
        batch.set_state_key(key, crate::StateValue::Null, None);
    }
}

fn stage_prune(
    store: &StateStore,
    batch: &mut crate::StateBatch<'_>,
    client_s: &str,
    targets: &crate::ft::ProfileTargets,
    at: u64,
) {
    let mut remove = Vec::new();
    for key in store.pmksa_keys_for_client(client_s, at) {
        let StateKey::UserField { client, field } = &key else {
            continue;
        };
        let Some(ap_cn) = client.strip_prefix("ap:") else {
            continue;
        };
        let Some(rest) = field.strip_prefix(PMKSA_PREFIX) else {
            continue;
        };
        let Some((mac, iface)) = rest.rsplit_once(':') else {
            continue;
        };
        if mac != client_s {
            continue;
        }
        if !targets.iter().any(|(ta, ti, _, _)| ta == ap_cn && ti == iface) {
            remove.push(key);
        }
    }
    for key in remove {
        batch.set_state_key(key, crate::StateValue::Null, None);
    }
}

/// Recompute and replace the OKC PMKSA entries for one client from its current
/// association and cached PMK (802.11-2020 §12.6.10.3 PMKSA caching, §12.7.1.3
/// PMKID derivation).
pub fn update_neighbors(
    store: &StateStore,
    ap_cn: &str,
    iface: &str,
    client_s: &str,
    at: u64,
) -> usize {
    let mut batch = store.batch();
    let n = update_neighbors_inner(store, &mut batch, ap_cn, iface, client_s, at, None);
    let _ = batch.commit();
    n
}

fn update_neighbors_inner(
    store: &StateStore,
    batch: &mut crate::StateBatch<'_>,
    ap_cn: &str,
    iface: &str,
    client_s: &str,
    at: u64,
    known_pmk: Option<&[u8]>,
) -> usize {
    let Some(client_mac) = parse_mac(client_s) else {
        return 0;
    };
    let Some(profile) = crate::ft::profile_for(store, ap_cn, iface, at) else {
        stage_clear_client(store, batch, client_s, at);
        return 0;
    };
    if !is_enterprise(&profile.encryption) {
        stage_clear_client(store, batch, client_s, at);
        return 0;
    }
    let Some((profile, targets)) = crate::ft::okc_targets(store, ap_cn, iface, at) else {
        stage_clear_client(store, batch, client_s, at);
        return 0;
    };
    if client_uses_ft(store, client_s, at) {
        // FT-capable client: the target BSSes get an FT PMKSA (XXKey) instead;
        // installing an OKC entry here would overwrite it in hostapd.
        return 0;
    }
    let pmk: [u8; 32] = match known_pmk {
        Some(p) if p.len() == 32 => p.try_into().expect("checked pmk length"),
        _ => match lookup_pmk(store, client_s, &profile.ssid, at) {
            Some(p) if p.len() == 32 => p.try_into().expect("checked pmk length"),
            _ => {
                stage_clear_client(store, batch, client_s, at);
                return 0;
            }
        },
    };
    let akmp = akmp_for_encryption(&profile.encryption);
    let mut written = 0usize;
    let mut new_keys = 0usize;
    for (target_ap, target_iface, bssid, _target_prof) in targets.iter() {
        let pmkid = derive_pmkid(&pmk, bssid, &client_mac, akmp);
        if store.hot_pmksa_key(target_ap, client_s, target_iface).is_none() {
            new_keys += 1;
        }
        batch.set_pmksa_record(
            target_ap,
            client_s,
            target_iface,
            crate::PmksaRecord {
                iface: target_iface.to_string(),
                mac: client_s.to_string(),
                pmk,
                pmkid,
                akmp,
                expires_s: PMKSA_EXPIRES_S,
            },
            Some(at + PMKSA_TTL_MS),
        );
        written += 1;
    }
    if store.pmksa_count_for_client(client_s) + new_keys > targets.len() {
        stage_prune(store, batch, client_s, &targets, at);
    }
    written
}

pub(crate) fn lookup_xxkey(store: &StateStore, client_s: &str, ssid: &str, enc: &str, key: &str, at: u64) -> Option<Vec<u8>> {
    if let Some(v) = store.get(
        &StateKey::UserField { client: client_s.to_string(), field: "ft_xxkey".into() },
        at,
    ) {
        if v.get("ssid").and_then(|x| x.as_str()) == Some(ssid) {
            if let Some(k) = v.get("xxkey").and_then(|x| x.as_str()).and_then(hex_decode) {
                if k.len() == 32 {
                    return Some(k);
                }
            }
        }
    }
    if crate::encryption::is_psk(enc) {
        return Some(crate::ptk::pmk_from_psk(key, ssid).to_vec());
    }
    // EAP: FT XXKey is the second 256 bits of the MSK; fall back to PMK if
    // only the first half is available.
    let keys = [
        StateKey::Pmk { client: client_s.to_string(), pmkid: ssid.to_string() },
        StateKey::Pmk { client: client_s.to_string(), pmkid: String::new() },
    ];
    for key_state in keys {
        if let Some(v) = store.get(&key_state, at) {
            if let Some(msk) = v.get("msk").and_then(|x| x.as_str()).and_then(hex_decode) {
                if msk.len() >= 64 {
                    return Some(msk[32..64].to_vec());
                }
            }
            if let Some(pmk) = v.get("pmk").and_then(|x| x.as_str()).and_then(hex_decode) {
                if pmk.len() == 32 {
                    return Some(pmk);
                }
            }
        }
    }
    None
}

/// FT PMKSA pre-seeding: preload the XXKey/PMKSA into all non-split-MAC BSSes
/// of the same SSID so a target AP can run hostapd's FT auth/reassoc and derive
/// PMK-R1/PTK for its own BSSID (802.11-2020 §12.7.1.6.3/§12.7.1.6.4).
/// Split-MAC APs hold no PMKs and are excluded. For controller-handshake
/// split-MAC the controller still owns the dataplane TK (reported back via
/// `/v1/agent/tk`).
pub fn update_ft_pmksa(store: &StateStore, client_s: &str, at: u64) -> usize {
    let mut batch = store.batch();
    let n = update_ft_pmksa_inner(store, &mut batch, client_s, at, None, None);
    let _ = batch.commit();
    n
}

fn update_ft_pmksa_inner(
    store: &StateStore,
    batch: &mut crate::StateBatch<'_>,
    client_s: &str,
    at: u64,
    known_xxkey: Option<&[u8]>,
    known_ap_iface: Option<(&str, &str)>,
) -> usize {
    let Some(client_mac) = parse_mac(client_s) else {
        return 0;
    };
    let ap_owned;
    let iface_owned;
    let (ap, iface): (&str, &str) = if let Some(pair) = known_ap_iface { pair } else {
        ap_owned = match store
            .get(&StateKey::UserField { client: client_s.to_string(), field: "ap".into() }, at)
            .and_then(|v| v.as_str().map(String::from))
        {
            Some(v) => v,
            None => return 0,
        };
        iface_owned = match store
            .get(&StateKey::UserField { client: client_s.to_string(), field: "iface".into() }, at)
            .and_then(|v| v.as_str().map(String::from))
        {
            Some(v) => v,
            None => return 0,
        };
        (&ap_owned, &iface_owned)
    };
    let Some((profile, targets)) = crate::ft::ft_targets(store, ap, iface, at) else {
        return 0;
    };
    if !profile.controller_handshake && !client_uses_ft(store, client_s, at) {
        // AP-handshake BSS and client did not negotiate FT: no FT PMKSA
        // needed (OKC/PMK handling owns non-FT clients).
        return 0;
    }
    let xxkey = match known_xxkey {
        Some(k) if k.len() == 32 => k.to_vec(),
        _ => match lookup_xxkey(store, client_s, &profile.ssid, &profile.encryption, &profile.key, at) {
            Some(k) => k,
            None => return 0,
        },
    };
    write_ft_pmksa_targets(
        store,
        batch,
        client_s,
        client_mac,
        ap,
        &xxkey,
        &profile.encryption,
        &targets,
        at,
    )
}

fn write_ft_pmksa_targets(
    store: &StateStore,
    batch: &mut crate::StateBatch<'_>,
    client_s: &str,
    client_mac: impl std::borrow::Borrow<[u8; 6]>,
    _ap: &str,
    xxkey: &[u8],
    encryption: &str,
    targets: &crate::ft::ProfileTargets,
    at: u64,
) -> usize {
        let client_mac = std::borrow::Borrow::<[u8; 6]>::borrow(&client_mac);
    #[cfg(test)]
    let misc_t0 = crate::eap_relay::thread_cpu_ns();
    let akmp = akmp_for_ft(encryption);
    let pmk: [u8; 32] = match xxkey.try_into() {
        Ok(p) => p,
        Err(_) => return 0,
    };
    let mut written = 0usize;
    let mut new_keys = 0usize;
    #[cfg(test)]
    crate::eap_relay::OKC_MISC_NS.fetch_add(
        crate::eap_relay::thread_cpu_ns().saturating_sub(misc_t0),
        std::sync::atomic::Ordering::Relaxed,
    );
    for (target_ap, target_iface, bssid, _) in targets {
        #[cfg(test)]
        let derive_t0 = crate::eap_relay::thread_cpu_ns();
        let pmkid = derive_pmkid(xxkey, bssid, client_mac, akmp);
        #[cfg(test)]
        crate::eap_relay::OKC_DERIVE_NS.fetch_add(
            crate::eap_relay::thread_cpu_ns().saturating_sub(derive_t0),
            std::sync::atomic::Ordering::Relaxed,
        );
        #[cfg(test)]
        let json_t0 = crate::eap_relay::thread_cpu_ns();
        if store.hot_pmksa_key(target_ap, client_s, target_iface).is_none() {
            new_keys += 1;
        }
        batch.set_pmksa_record(
            target_ap,
            client_s,
            target_iface,
            crate::PmksaRecord {
                iface: target_iface.to_string(),
                mac: client_s.to_string(),
                pmk,
                pmkid,
                akmp,
                expires_s: PMKSA_EXPIRES_S,
            },
            Some(at + PMKSA_TTL_MS),
        );
        #[cfg(test)]
        crate::eap_relay::OKC_JSON_NS.fetch_add(
            crate::eap_relay::thread_cpu_ns().saturating_sub(json_t0),
            std::sync::atomic::Ordering::Relaxed,
        );
        written += 1;
    }
    if store.pmksa_count_for_client(client_s) + new_keys > targets.len() {
        stage_prune(store, batch, client_s, targets, at);
    }
    written
}

/// Called on every association report for a client.
pub fn on_client_assoc(
    store: &StateStore,
    ap_cn: &str,
    iface: &str,
    client_s: &str,
    _new_assoc: bool,
    at: u64,
) {
    if parse_mac(client_s).is_none() {
        return;
    }
    let mut batch = store.batch();
    if crate::users::is_client_blacklisted(store, client_s, at) {
        stage_clear_client(store, &mut batch, client_s, at);
        let _ = batch.commit();
        return;
    }
    update_neighbors_inner(store, &mut batch, ap_cn, iface, client_s, at, None);
    update_ft_pmksa_inner(store, &mut batch, client_s, at, None, Some((ap_cn, iface)));
    let _ = batch.commit();
}

/// A fresh RADIUS PMK was captured: recompute OKC entries for the client's
/// current AP/iface if known.
pub fn on_pmk_available(store: &StateStore, client_s: &str, at: u64) {
    let mut batch = store.batch();
    on_pmk_available_staged(store, &mut batch, client_s, at);
    let _ = batch.commit();
}

pub(crate) fn on_pmk_available_staged(
    store: &StateStore,
    batch: &mut crate::StateBatch<'_>,
    client_s: &str,
    at: u64,
) {
    if parse_mac(client_s).is_none() {
        return;
    }
    if crate::users::is_client_blacklisted(store, client_s, at) {
        stage_clear_client(store, batch, client_s, at);
        return;
    }
    let ap = store
        .get(
            &StateKey::UserField { client: client_s.to_string(), field: "ap".into() },
            at,
        )
        .and_then(|v| v.as_str().map(String::from));
    let iface = store
        .get(
            &StateKey::UserField { client: client_s.to_string(), field: "iface".into() },
            at,
        )
        .and_then(|v| v.as_str().map(String::from));
    if let (Some(ap), Some(iface)) = (ap, iface) {
        update_neighbors_inner(store, batch, &ap, &iface, client_s, at, None);
    }
    update_ft_pmksa_inner(store, batch, client_s, at, None, None);
}

pub(crate) fn on_pmk_available_with_keys_staged(
    store: &StateStore,
    batch: &mut crate::StateBatch<'_>,
    client_s: &str,
    ap_cn: &str,
    iface: &str,
    at: u64,
    pmk: &[u8; 32],
    xxkey: Option<&[u8; 32]>,
    known_profile: Option<&std::sync::Arc<crate::ft::ProfileInfo>>,
    known_targets: Option<&crate::ft::ProfileTargetResult>,
    client_mac: impl std::borrow::Borrow<[u8; 6]>,
) {
        let client_mac = std::borrow::Borrow::<[u8; 6]>::borrow(&client_mac);
    if crate::users::is_client_blacklisted(store, client_s, at) {
        stage_clear_client(store, batch, client_s, at);
        return;
    }
    // Controller-handshake profiles use the FT PMKSA target set below instead
    // of OKC neighbor PMKSAs; it also prunes stale entries.
    let controller_handshake = match known_profile {
        Some(p) => p.controller_handshake,
        None => crate::ft::profile_for(store, ap_cn, iface, at)
            .is_some_and(|p| p.controller_handshake),
    };
    if !controller_handshake {
        update_neighbors_inner(store, batch, ap_cn, iface, client_s, at, Some(pmk));
    }
    // FT XXKey is the second 256 bits of the MSK when present; otherwise the
    // PMK is the fallback keying material. Passing it directly avoids reading
    // the just-staged PMK back out of the store.
    let keyed_key: &[u8] = match xxkey {
        Some(x) => x.as_slice(),
        None => pmk.as_slice(),
    };
    if let Some((profile, targets)) = known_targets {
        update_ft_pmksa_with_targets(
            store,
            batch,
            client_s,
            client_mac,
            ap_cn,
            at,
            Some(keyed_key),
            profile,
            targets,
        );
    } else {
        update_ft_pmksa_inner(
            store,
            batch,
            client_s,
            at,
            Some(keyed_key),
            Some((ap_cn, iface)),
        );
    }
}

fn update_ft_pmksa_with_targets(
    store: &StateStore,
    batch: &mut crate::StateBatch<'_>,
    client_s: &str,
    client_mac: impl std::borrow::Borrow<[u8; 6]>,
    ap: &str,
    at: u64,
    known_xxkey: Option<&[u8]>,
    profile: &crate::ft::ProfileInfo,
    targets: &crate::ft::ProfileTargets,
) -> usize {
        let client_mac = std::borrow::Borrow::<[u8; 6]>::borrow(&client_mac);
    let xxkey_owned: Vec<u8>;
    let xxkey: &[u8] = match known_xxkey {
        Some(k) if k.len() == 32 => k,
        _ => match lookup_xxkey(store, client_s, &profile.ssid, &profile.encryption, &profile.key, at) {
            Some(k) => {
                xxkey_owned = k;
                &xxkey_owned
            }
            None => return 0,
        },
    };
    write_ft_pmksa_targets(
        store,
        batch,
        client_s,
        client_mac,
        ap,
        xxkey,
        &profile.encryption,
        targets,
        at,
    )
}

/// Recompute OKC entries for all known clients on an AP (BSS map update).
pub fn recompute_for_ap(store: &StateStore, ap_cn: &str, at: u64) {
    let mut clients = Vec::new();
    for u in store.client_field_snapshot("ap", at) {
        let StateKey::UserField { client, .. } = &u.key else {
            continue;
        };
        if u.value.as_str() != Some(ap_cn) {
            continue;
        }
        if let Some(iface) = store
            .get(
                &StateKey::UserField { client: client.clone(), field: "iface".into() },
                at,
            )
            .and_then(|v| v.as_str().map(String::from))
        {
            clients.push((client.clone(), iface));
        }
    }
    for (client, iface) in clients {
        let mut batch = store.batch();
        if crate::users::is_client_blacklisted(store, &client, at) {
            stage_clear_client(store, &mut batch, &client, at);
            let _ = batch.commit();
            continue;
        }
        update_neighbors_inner(store, &mut batch, ap_cn, &iface, &client, at, None);
        update_ft_pmksa_inner(store, &mut batch, &client, at, None, Some((ap_cn, &iface)));
        let _ = batch.commit();
    }
}

fn encryption_is_keyed(enc: &str) -> bool {
    !crate::encryption::is_open(enc)
}

fn profile_is_keyed(value: &serde_json::Value) -> bool {
    let enc = value
        .get("encryption")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    encryption_is_keyed(enc)
}

fn ap_keyed_ifaces(store: &StateStore, ap_cn: &str, at: u64) -> std::collections::HashSet<String> {
    let mut out = std::collections::HashSet::new();
    for (_, v) in store.ap_user_fields(ap_cn, "profile:", at) {
        if !profile_is_keyed(&v) {
            continue;
        }
        // Split-MAC APs never receive PMKSA entries: the controller owns
        // their crypto and they cannot query PMKs.
        if v.get("tunnel_mode").and_then(|x| x.as_str()) == Some("gre-raw-crypted") {
            continue;
        }
        if let Some(ifname) = v.get("ifname").and_then(|x| x.as_str()) {
            out.insert(ifname.to_string());
        }
        if let Some(ifaces) = v.get("ifaces").and_then(|x| x.as_str()) {
            for iface in ifaces.split(',') {
                let iface = iface.trim();
                if !iface.is_empty() {
                    out.insert(iface.to_string());
                }
            }
        }
    }
    out
}

/// PMK lookup scoped to keyed SSIDs configured on this AP. `requested` is
/// the state-store PMK key (normally the SSID); an empty value is accepted
/// only when the AP hosts a single keyed SSID.
pub(crate) fn pmk_for_ap(
    store: &StateStore,
    ap_cn: &str,
    client_s: &str,
    requested: &str,
    at: u64,
) -> Option<serde_json::Value> {
    let ssids: Vec<String> = store
        .ap_user_fields(ap_cn, "profile:", at)
        .into_iter()
        .filter_map(|(_, v)| {
            if !profile_is_keyed(&v) {
                return None;
            }
            v.get("ssid").and_then(|x| x.as_str()).map(String::from)
        })
        .collect();
    if ssids.is_empty() {
        return None;
    }
    if !requested.is_empty() {
        if !ssids.iter().any(|s| s == requested) {
            return None;
        }
        return store.get(
            &StateKey::Pmk {
                client: client_s.to_string(),
                pmkid: requested.to_string(),
            },
            at,
        );
    }
    for ssid in &ssids {
        if let Some(v) = store.get(
            &StateKey::Pmk {
                client: client_s.to_string(),
                pmkid: ssid.clone(),
            },
            at,
        ) {
            return Some(v);
        }
    }
    if ssids.len() == 1 {
        return store.get(
            &StateKey::Pmk {
                client: client_s.to_string(),
                pmkid: String::new(),
            },
            at,
        );
    }
    None
}

/// On-demand key-service lookup for a target AP: derive the target-BSSID
/// PMKSA from the controller's cached PMK/XXKey. Used when a client roams to
/// an AP that was not preprovisioned through desired state.
pub fn pmksa_for_target(
    store: &StateStore,
    ap_cn: &str,
    iface: &str,
    client_s: &str,
    at: u64,
) -> Option<serde_json::Value> {
    if crate::users::is_client_blacklisted(store, client_s, at) {
        return None;
    }
    let client_mac = parse_mac(client_s)?;
    let profile = crate::ft::profile_for(store, ap_cn, iface, at)?;
    if !encryption_is_keyed(&profile.encryption) || profile.is_splitmac() {
        return None;
    }
    let bssid = crate::ft::bssid_for(store, ap_cn, iface, at)?;
    if profile.ft && (profile.controller_handshake || client_uses_ft(store, client_s, at)) {
        let xxkey = lookup_xxkey(
            store,
            client_s,
            &profile.ssid,
            &profile.encryption,
            &profile.key,
            at,
        )?;
        let akmp = akmp_for_ft(&profile.encryption);
        let pmkid = derive_pmkid(&xxkey, &bssid, &client_mac, akmp);
        return Some(serde_json::json!({
            "iface": iface,
            "mac": client_s,
            "pmk": hex_encode(&xxkey),
            "pmkid": hex_encode(&pmkid),
            "akmp": akmp,
            "expires_s": PMKSA_EXPIRES_S,
            "source_ap": ap_cn,
        }));
    }
    if profile.okc && !profile.controller_handshake && is_enterprise(&profile.encryption) {
        let pmk = lookup_pmk(store, client_s, &profile.ssid, at)?;
        let akmp = akmp_for_encryption(&profile.encryption);
        let pmkid = derive_pmkid(&pmk, &bssid, &client_mac, akmp);
        return Some(serde_json::json!({
            "iface": iface,
            "mac": client_s,
            "pmk": hex_encode(&pmk),
            "pmkid": hex_encode(&pmkid),
            "akmp": akmp,
            "expires_s": PMKSA_EXPIRES_S,
            "source_ap": ap_cn,
        }));
    }
    None
}

/// Build the desired-state `pmksa` array for one AP.
pub fn desired_pmksa(store: &StateStore, ap_cn: &str, at: u64) -> Vec<serde_json::Value> {
    let local_keyed = ap_keyed_ifaces(store, ap_cn, at);
    let mut out = Vec::new();
    for (_field, v) in store.ap_user_fields(ap_cn, PMKSA_PREFIX, at) {
        let v = &v;
        let (Some(iface), Some(mac), Some(pmk), Some(pmkid)) = (
            v.get("iface").and_then(|x| x.as_str()),
            v.get("mac").and_then(|x| x.as_str()),
            v.get("pmk").and_then(|x| x.as_str()),
            v.get("pmkid").and_then(|x| x.as_str()),
        ) else {
            continue;
        };
        if !local_keyed.contains(iface) {
            continue;
        }
        if crate::users::is_client_blacklisted(store, mac, at) {
            continue;
        }
        let akmp = v.get("akmp").and_then(serde_json::Value::as_u64).unwrap_or(1);
        let expires = v.get("expires_s").and_then(serde_json::Value::as_u64).unwrap_or(u64::from(PMKSA_EXPIRES_S));
        out.push(serde_json::json!({
            "iface": iface,
            "mac": mac,
            "pmk": pmk,
            "pmkid": pmkid,
            "akmp": akmp,
            "expires_s": expires,
        }));
    }
    out.sort_by(|a, b| {
        let ka = (a["iface"].as_str().unwrap_or(""), a["mac"].as_str().unwrap_or(""));
        let kb = (b["iface"].as_str().unwrap_or(""), b["mac"].as_str().unwrap_or(""));
        ka.cmp(&kb)
    });
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store() -> StateStore {
        StateStore::new("okc-test")
    }

    fn profile(store: &StateStore, ap: &str, iface: &str, ssid: &str, enc: &str, okc: bool, keyed: bool) {
        store.set_local(
            StateKey::UserField {
                client: format!("ap:{ap}"),
                field: format!("profile:default_{iface}"),
            },
            serde_json::json!({
                "ifnames": iface,
                "ifname": iface,
                "profile_name": ssid,
                "ssid": ssid,
                "encryption": enc,
                "key": "",
                "okc": okc,
                "ft": keyed,
                "controller_handshake": keyed,
            }),
            None,
        );
    }

    fn bss(store: &StateStore, ap: &str, iface: &str, mac: &str) {
        let key = StateKey::UserField { client: format!("ap:{ap}"), field: "bss_map".into() };
        let mut map = store
            .get(&key, crate::now_ms())
            .and_then(|v| v.as_object().cloned())
            .unwrap_or_default();
        map.insert(iface.into(), serde_json::json!(mac));
        store.set_local(key, serde_json::Value::Object(map), None);
    }

    fn place(store: &StateStore, ap: &str, x: f64, y: f64) {
        let key = crate::rf::floorplan_key("1");
        let mut fp = store
            .get(&key, crate::now_ms())
            .and_then(|v| serde_json::from_value::<crate::rf::Floorplan>(v).ok())
            .unwrap_or(crate::rf::Floorplan {
                floor: "1".into(), site: "s".into(), holes: vec![], name: "1".into(),
                width_m: 100.0, height_m: 100.0, image_svg: None, scale_m_per_unit: 1.0,
                scale_source: String::new(), scale_confidence: 1.0, walls: vec![],
                ap_placements: vec![], areas: Vec::new(), default_wall_profile: None,
                default_wall_attenuation_db: 3.0, floor_attenuation_db: 12.0, z_m: Some(0.0),
            });
        fp.ap_placements.push(crate::rf::ApPlacement {
            ap: ap.into(), x, y, height_m: 3.0, facing_deg: None, azimuth_deg: None,
            elevation_deg: None, tx_power_dbm: None, antenna_gain_dbi: None, antenna_profile: None,
        });
        crate::rf::save_floorplan(store, &fp).unwrap();
    }

    #[test]
    fn okc_pmkid_derivation_and_akmp() {
        let pmk = [0x55u8; 32];
        let a = derive_pmkid(&pmk, &[1; 6], &[2; 6], 1);
        let b = derive_pmkid(&pmk, &[1; 6], &[2; 6], 1);
        assert_eq!(a, b);
        let c = derive_pmkid(&pmk, &[3; 6], &[2; 6], 1);
        assert_ne!(a, c, "target BSSID changes PMKID");
        let sha = derive_pmkid(&pmk, &[1; 6], &[2; 6], 1 << 7);
        assert_ne!(a, sha, "SHA256 AKM uses a different PMKID hash");
        assert_eq!(akmp_for_encryption("wpa2"), 1);
        assert_eq!(akmp_for_encryption("wpa3"), 1 << 7);
    }

    #[test]
    fn okc_assoc_distributes_pmksa_to_neighbors_only() {
        let s = store();
        let client = "02:00:00:00:00:40";
        profile(&s, "ap1", "w2v5", "ssid", "wpa2", true, false);
        profile(&s, "ap2", "w2v5", "ssid", "wpa2", true, false);
        profile(&s, "far", "w2v5", "ssid", "wpa2", true, false);
        bss(&s, "ap1", "w2v5", "02:00:00:00:04:01");
        bss(&s, "ap2", "w2v5", "02:00:00:00:04:02");
        bss(&s, "far", "w2v5", "02:00:00:00:04:03");
        place(&s, "ap1", 5.0, 5.0);
        place(&s, "ap2", 10.0, 5.0);
        place(&s, "far", 80.0, 5.0);
        let pmk = [0x66u8; 32];
        s.set_local(
            StateKey::Pmk { client: client.into(), pmkid: "ssid".into() },
            serde_json::json!({"pmk": hex_encode(&pmk), "msk": ""}),
            None,
        );
        s.set_local(
            StateKey::UserField { client: client.into(), field: "ap".into() },
            serde_json::json!("ap1"),
            None,
        );
        s.set_local(
            StateKey::UserField { client: client.into(), field: "iface".into() },
            serde_json::json!("w2v5"),
            None,
        );
        let now = crate::now_ms();
        on_pmk_available(&s, client, now);
        let keys = desired_pmksa(&s, "ap2", now);
        assert_eq!(keys.len(), 1, "neighbor ap2 gets PMKSA: {keys:?}");
        assert_eq!(keys[0]["mac"], client);
        assert_eq!(keys[0]["akmp"], 1);
        assert_eq!(keys[0]["pmk"], hex_encode(&pmk));
        let want_pmkid = derive_pmkid(&pmk, &[0x02, 0, 0, 0, 0x04, 0x02], &[0x02, 0, 0, 0, 0, 0x40], 1);
        assert_eq!(keys[0]["pmkid"], hex_encode(&want_pmkid));
        assert!(desired_pmksa(&s, "far", now).is_empty(), "far AP not a neighbor");
        // Moving to ap2 prunes/retargets.
        s.set_local(
            StateKey::UserField { client: client.into(), field: "ap".into() },
            serde_json::json!("ap2"),
            None,
        );
        on_client_assoc(&s, "ap2", "w2v5", client, true, now + 1);
        assert_eq!(desired_pmksa(&s, "ap1", now + 1).len(), 1);
        assert!(desired_pmksa(&s, "far", now + 1).is_empty());
    }

    #[test]
    fn okc_disabled_or_keyed_has_no_entries() {
        let s = store();
        let client = "02:00:00:00:00:41";
        profile(&s, "ap1", "w2v5", "ssid", "wpa2", false, false);
        profile(&s, "ap2", "w2v5", "ssid", "wpa2", false, false);
        bss(&s, "ap1", "w2v5", "02:00:00:00:05:01");
        bss(&s, "ap2", "w2v5", "02:00:00:00:05:02");
        place(&s, "ap1", 1.0, 1.0);
        place(&s, "ap2", 2.0, 1.0);
        s.set_local(
            StateKey::Pmk { client: client.into(), pmkid: "ssid".into() },
            serde_json::json!({"pmk": hex_encode(&[0x77u8; 32]), "msk": ""}),
            None,
        );
        on_client_assoc(&s, "ap1", "w2v5", client, true, crate::now_ms());
        assert!(desired_pmksa(&s, "ap2", crate::now_ms()).is_empty());
    }
    #[test]
    fn okc_disabling_profile_or_missing_pmk_cleans_entries() {
        let s = store();
        let client = "02:00:00:00:00:42";
        profile(&s, "ap1", "w2v5", "ssid", "wpa2", true, false);
        profile(&s, "ap2", "w2v5", "ssid", "wpa2", true, false);
        bss(&s, "ap1", "w2v5", "02:00:00:00:06:01");
        bss(&s, "ap2", "w2v5", "02:00:00:00:06:02");
        place(&s, "ap1", 1.0, 1.0);
        place(&s, "ap2", 2.0, 1.0);
        s.set_local(
            StateKey::Pmk { client: client.into(), pmkid: "ssid".into() },
            serde_json::json!({"pmk": hex_encode(&[0x33u8; 32]), "msk": ""}),
            None,
        );
        let now = crate::now_ms();
        on_client_assoc(&s, "ap1", "w2v5", client, true, now);
        assert_eq!(desired_pmksa(&s, "ap2", now).len(), 1);
        // Disabling OKC on the target must prune its stale PMKSA entry.
        profile(&s, "ap2", "w2v5", "ssid", "wpa2", false, false);
        on_client_assoc(&s, "ap1", "w2v5", client, false, now + 1);
        assert!(desired_pmksa(&s, "ap2", now + 1).is_empty());
        // Missing PMK also clears all target entries.
        profile(&s, "ap2", "w2v5", "ssid", "wpa2", true, false);
        on_client_assoc(&s, "ap1", "w2v5", client, false, now + 2);
        assert_eq!(desired_pmksa(&s, "ap2", now + 2).len(), 1);
        s.set_local(
            StateKey::Pmk { client: client.into(), pmkid: "ssid".into() },
            serde_json::Value::Null,
            None,
        );
        on_client_assoc(&s, "ap1", "w2v5", client, false, now + 3);
        assert!(desired_pmksa(&s, "ap2", now + 3).is_empty());
    }

    #[test]
    fn blacklisted_client_gets_no_pmksa() {
        let s = store();
        let client = "02:00:00:00:00:44";
        profile(&s, "ap1", "w2v5", "ssid", "wpa2", true, false);
        profile(&s, "ap2", "w2v5", "ssid", "wpa2", true, false);
        bss(&s, "ap1", "w2v5", "02:00:00:00:08:01");
        bss(&s, "ap2", "w2v5", "02:00:00:00:08:02");
        place(&s, "ap1", 1.0, 1.0);
        place(&s, "ap2", 2.0, 1.0);
        s.set_local(
            StateKey::Pmk { client: client.into(), pmkid: "ssid".into() },
            serde_json::json!({"pmk": hex_encode(&[0x99u8; 32]), "msk": ""}),
            None,
        );
        s.set_local(
            StateKey::UserField { client: client.into(), field: "ap".into() },
            serde_json::json!("ap1"),
            None,
        );
        s.set_local(
            StateKey::UserField { client: client.into(), field: "iface".into() },
            serde_json::json!("w2v5"),
            None,
        );
        let now = crate::now_ms();
        crate::users::blacklist_client(&s, client, None, "test", now).unwrap();
        on_pmk_available(&s, client, now);
        assert!(desired_pmksa(&s, "ap2", now).is_empty());
        assert!(pmksa_for_target(&s, "ap2", "w2v5", client, now).is_none());
    }

    #[test]
    fn desired_pmksa_only_serves_local_keyed_ifaces() {
        let s = store();
        let client = "02:00:00:00:00:45";
        profile(&s, "ap2", "w2v5", "ssid", "wpa2", true, false);
        profile(&s, "ap2", "w5v5", "guest", "open", true, false);
        for (iface, pmk) in [("w2v5", [0x11u8; 32]), ("w5v5", [0x22u8; 32]), ("foreign", [0x33u8; 32])] {
            s.set_pmksa_record(
                "ap2",
                client,
                iface,
                crate::PmksaRecord {
                    iface: iface.into(),
                    mac: client.into(),
                    pmk,
                    pmkid: [0x44; 16],
                    akmp: 1,
                    expires_s: PMKSA_EXPIRES_S,
                },
                None,
            );
        }
        let now = crate::now_ms();
        let entries = desired_pmksa(&s, "ap2", now);
        assert_eq!(entries.len(), 1, "{entries:?}");
        assert_eq!(entries[0]["iface"], "w2v5");
        assert!(pmksa_for_target(&s, "ap2", "w5v5", client, now).is_none());
    }

    #[test]
    fn non_keyed_ft_pmksa_selected_by_client_ft_capability() {
        let s = store();
        let client = "02:00:00:00:00:46";
        for ap in ["ap1", "ap2"] {
            s.set_local(
                StateKey::UserField {
                    client: format!("ap:{ap}"),
                    field: "profile:default_radio0".into(),
                },
                serde_json::json!({
                    "ifaces": "default_radio0",
                    "ifname": "w2v5",
                    "profile_name": "ssid",
                    "ssid": "ssid",
                    "encryption": "wpa2",
                    "key": "",
                    "ft": true,
                    "okc": true,
                    "controller_handshake": false,
                }),
                None,
            );
        }
        bss(&s, "ap1", "w2v5", "02:00:00:00:09:01");
        bss(&s, "ap2", "w2v5", "02:00:00:00:09:02");
        place(&s, "ap1", 1.0, 1.0);
        place(&s, "ap2", 2.0, 1.0);
        let now = crate::now_ms();
        let pmk = [0x44u8; 32];
        let xxkey = [0x77u8; 32];
        let mut msk = pmk.to_vec();
        msk.extend_from_slice(&xxkey);
        s.set_local(
            StateKey::Pmk { client: client.into(), pmkid: "ssid".into() },
            serde_json::json!({"pmk": hex_encode(&pmk), "msk": hex_encode(&msk)}),
            None,
        );
        for field in ["ap", "iface"] {
            s.set_local(
                StateKey::UserField { client: client.into(), field: field.into() },
                serde_json::json!(if field == "ap" { "ap1" } else { "w2v5" }),
                None,
            );
        }
        // FT-capable client: neighbor gets the FT PMKSA (XXKey + FT AKMP).
        s.set_local(
            StateKey::UserField { client: client.into(), field: "assoc_ft".into() },
            serde_json::json!(true),
            None,
        );
        assert_eq!(update_ft_pmksa(&s, client, now), 2);
        let entries = desired_pmksa(&s, "ap2", now);
        assert_eq!(entries.len(), 1, "{entries:?}");
        assert_eq!(entries[0]["pmk"], hex_encode(&xxkey));
        assert_eq!(entries[0]["akmp"], crate::ft_keys::WPA_KEY_MGMT_FT_IEEE8021X);
        let want_ft = derive_pmkid(
            &xxkey,
            &[0x02, 0, 0, 0, 0x09, 0x02],
            &[0x02, 0, 0, 0, 0, 0x46],
            crate::ft_keys::WPA_KEY_MGMT_FT_IEEE8021X,
        );
        assert_eq!(entries[0]["pmkid"], hex_encode(&want_ft));
        // Non-FT client on the same BSS: OKC PMKSA (PMK + non-FT AKMP) wins.
        s.set_local(
            StateKey::UserField { client: client.into(), field: "assoc_ft".into() },
            serde_json::json!(false),
            None,
        );
        on_pmk_available(&s, client, now + 1);
        let entries = desired_pmksa(&s, "ap2", now + 1);
        assert_eq!(entries.len(), 1, "{entries:?}");
        assert_eq!(entries[0]["pmk"], hex_encode(&pmk));
        assert_eq!(entries[0]["akmp"], 1);
        let want_okc = derive_pmkid(
            &pmk,
            &[0x02, 0, 0, 0, 0x09, 0x02],
            &[0x02, 0, 0, 0, 0, 0x46],
            1,
        );
        assert_eq!(entries[0]["pmkid"], hex_encode(&want_okc));
        // On-demand lookup follows the same FT/OKC split.
        assert_eq!(
            pmksa_for_target(&s, "ap2", "w2v5", client, now + 1).unwrap()["pmk"],
            hex_encode(&pmk)
        );
        s.set_local(
            StateKey::UserField { client: client.into(), field: "assoc_ft".into() },
            serde_json::json!(true),
            None,
        );
        assert_eq!(
            pmksa_for_target(&s, "ap2", "w2v5", client, now + 1).unwrap()["pmk"],
            hex_encode(&xxkey)
        );
    }

    #[test]
    fn keyed_ft_pmksa_uses_shared_r0kh_and_ft_akmp() {
        let s = store();
        let client = "02:00:00:00:00:43";
        profile(&s, "ap1", "w2v5", "ssid", "wpa2", true, true);
        profile(&s, "ap2", "w2v5", "ssid", "wpa2", true, true);
        bss(&s, "ap1", "w2v5", "02:00:00:00:07:01");
        bss(&s, "ap2", "w2v5", "02:00:00:00:07:02");
        place(&s, "ap1", 1.0, 1.0);
        place(&s, "ap2", 2.0, 1.0);
        let now = crate::now_ms();
        s.set_local(
            StateKey::UserField { client: client.into(), field: "ap".into() },
            serde_json::json!("ap1"),
            None,
        );
        s.set_local(
            StateKey::UserField { client: client.into(), field: "iface".into() },
            serde_json::json!("w2v5"),
            None,
        );
        let xxkey = [0x88u8; 32];
        s.set_local(
            StateKey::UserField { client: client.into(), field: "ft_xxkey".into() },
            serde_json::json!({"ssid": "ssid", "xxkey": hex_encode(&xxkey)}),
            None,
        );
        let n = update_ft_pmksa(&s, client, now);
        assert_eq!(n, 2, "both keyed BSSes get the PMKSA");
        let entries = desired_pmksa(&s, "ap2", now);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0]["akmp"], 32); // WPA_KEY_MGMT_FT_IEEE8021X
        let want = derive_pmkid(
            &xxkey,
            &[0x02, 0, 0, 0, 0x07, 0x02],
            &[0x02, 0, 0, 0, 0, 0x43],
            32,
        );
        assert_eq!(entries[0]["pmkid"], hex_encode(&want));
        assert_eq!(entries[0]["pmk"], hex_encode(&xxkey));
        assert_eq!(entries[0]["expires_s"], crate::FT_KEY_LIFETIME_S);
        assert_eq!(PMKSA_TTL_MS, crate::FT_KEY_LIFETIME_MS);
    }

    #[test]
    fn splitmac_aps_receive_no_pmksa_and_are_not_queryable() {
        let s = store();
        let client = "02:00:00:00:00:4a";
        for ap in ["ap1", "ap2"] {
            s.set_local(
                StateKey::UserField {
                    client: format!("ap:{ap}"),
                    field: "profile:default_radio0".into(),
                },
                serde_json::json!({
                    "ifaces": "default_radio0",
                    "ifname": "w2v5",
                    "profile_name": "ssid",
                    "ssid": "ssid",
                    "encryption": "wpa2",
                    "key": "",
                    "ft": true,
                    "okc": true,
                    "controller_handshake": true,
                    "tunnel_mode": "gre-raw-crypted",
                }),
                None,
            );
        }
        bss(&s, "ap1", "w2v5", "02:00:00:00:0a:01");
        bss(&s, "ap2", "w2v5", "02:00:00:00:0a:02");
        place(&s, "ap1", 1.0, 1.0);
        place(&s, "ap2", 2.0, 1.0);
        let now = crate::now_ms();
        let xxkey = [0x99u8; 32];
        s.set_local(
            StateKey::UserField { client: client.into(), field: "ap".into() },
            serde_json::json!("ap1"),
            None,
        );
        s.set_local(
            StateKey::UserField { client: client.into(), field: "iface".into() },
            serde_json::json!("w2v5"),
            None,
        );
        s.set_local(
            StateKey::UserField { client: client.into(), field: "ft_xxkey".into() },
            serde_json::json!({"ssid": "ssid", "xxkey": hex_encode(&xxkey)}),
            None,
        );
        assert_eq!(update_ft_pmksa(&s, client, now), 0,
                   "split-MAC APs must not receive pre-seeded PMKSAs");
        assert!(desired_pmksa(&s, "ap2", now).is_empty());
        assert!(pmksa_for_target(&s, "ap2", "w2v5", client, now).is_none(),
                "split-MAC APs must not query PMKs on demand");
    }

}
