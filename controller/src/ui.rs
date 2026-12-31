//! Admin UI backend routes and embedded single-page dashboard.
//!
//! Routes are available without a client certificate so the browser UI can be
//! opened directly; admin-only configuration APIs still require a controller
//! certificate.

use crate::config::ConfigManager;
use crate::rf::{self, ApPlacement, ApRfInput, Floorplan, Material, PlannedAp, Wall, WallProfile};
use crate::floorplan_import::{self, ImportModel};
use crate::{now_ms, StateKey, StateStore};
use serde::Deserialize;
use std::collections::HashMap;

pub enum UiBackend<'a> {
    Local { store: &'a StateStore, config: &'a ConfigManager },
}

impl UiBackend<'_> {
    #[must_use] pub fn store(&self) -> &StateStore {
        match self { UiBackend::Local { store, .. } => store }
    }
    fn client_action(&self, action: &str, mac: &str, reason: Option<&str>) -> Result<serde_json::Value, String> {
        let UiBackend::Local { store, config } = self;
        let at = now_ms();
        match action {
            "kick" => crate::users::kick_client(store, mac, "ui", at)
                .map(|()| serde_json::json!({"ok": true})),
            "reauth" => crate::users::force_reauth_client(store, mac, "ui", at)
                .map(|()| serde_json::json!({"ok": true})),
            "blacklist" => {
                if config.active_text().is_some() {
                    config.update_active_blacklist(mac, reason, false, "ui")?;
                }
                crate::users::blacklist_client(store, mac, reason, "ui", at)
                    .map(|entry| serde_json::json!({"ok": true, "entry": entry}))
            }
            "unblacklist" => {
                let existed = crate::users::is_client_blacklisted(store, mac, at);
                if config.active_text().is_some() {
                    config.update_active_blacklist(mac, None, true, "ui")?;
                }
                crate::users::unblacklist_client(store, mac, at)
                    .map(|removed| serde_json::json!({"ok": true, "removed": removed || existed}))
            }
            _ => Err("unknown client action".into()),
        }
    }
    fn set_state(&self, client: String, field: &str, value: serde_json::Value, ttl_ms: Option<u64>) {
        let UiBackend::Local { store, .. } = self;
        let expires = ttl_ms.map(|t| now_ms().saturating_add(t));
        store.set_local(StateKey::UserField { client, field: field.into() }, value, expires);
    }
    fn clear_state(&self, client: String, field: &str) {
        let UiBackend::Local { store, .. } = self;
        store.set_local(
            StateKey::UserField { client, field: field.into() },
            serde_json::Value::Null,
            None,
        );
    }
    fn active_text(&self) -> Option<String> {
        let UiBackend::Local { config, .. } = self;
        config.active_text()
    }
    fn candidate_text(&self) -> Option<String> {
        let UiBackend::Local { config, .. } = self;
        config.candidate_text()
    }
    fn set_path(&self, path: &str, value: &str) -> Result<(), String> {
        let UiBackend::Local { config, .. } = self;
        config.set_path(path, value).map(|_| ())
    }
    fn delete_path(&self, path: &str) -> Result<(), String> {
        let UiBackend::Local { config, .. } = self;
        config.delete_path(path).map(|_| ())
    }
    fn check_candidate(&self) -> Result<(), String> {
        let UiBackend::Local { config, .. } = self;
        config.check_candidate().map(|_| ())
    }
    fn commit(&self, actor: &str, comment: Option<&str>) -> Result<(), String> {
        let UiBackend::Local { config, .. } = self;
        config.commit(actor, comment, None).map(|_| ())
    }
    fn compare_with(&self, redact: bool) -> Result<String, String> {
        let UiBackend::Local { config, .. } = self;
        if redact { config.compare_redacted() } else { config.compare() }
    }
    fn load_override(&self, text: &str) -> Result<(), String> {
        let UiBackend::Local { config, .. } = self;
        config.load_override(text)
    }
    fn discard(&self) {
        let UiBackend::Local { config, .. } = self;
        config.discard();
    }
    async fn import_floorplan(&self, body: &[u8]) -> Result<serde_json::Value, String> {
        let res = floorplan_import::import_request(body).await?;
        serde_json::to_value(res).map_err(|e| e.to_string())
    }
    fn save_import_model(&self, model: &ImportModel) -> Result<Vec<Floorplan>, String> {
        let site = default_site_name(self);
        let mut floors = floorplan_import::floorplans_from_model(model)?;
        for fp in &mut floors {
            if let Some(existing) = floor_map_backend(self).into_iter().find(|x| x.floor == fp.floor) {
                fp.ap_placements = existing.ap_placements;
                if fp.site.is_empty() { fp.site = existing.site; }
            }
            fp.site.clone_from(&site);
        }
        let store = self.store();
        for fp in &floors {
            save_floor(self, fp)?;
            store.set_local(
                StateKey::UserField { client: format!("floorplan_source:{}", fp.floor), field: "config".into() },
                serde_json::json!({
                    "format": model.source.format,
                    "filename": model.source.filename,
                    "sha256": model.source.sha256,
                    "parser": model.source.parser,
                    "warnings": model.source.warnings,
                }),
                None,
            );
        }
        Ok(floors)
    }
}

const UI_HTML: &str = include_str!("ui.html");

fn json_resp(status: &str, body: &serde_json::Value) -> Vec<u8> {
    let bytes = serde_json::to_vec(body).unwrap_or_else(|_| b"{}".to_vec());
    let mut out = Vec::with_capacity(bytes.len() + 128);
    out.extend_from_slice(
        format!(
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            bytes.len()
        )
        .as_bytes(),
    );
    out.extend_from_slice(&bytes);
    out
}

fn bytes_resp(status: &str, content_type: &str, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len() + 128);
    out.extend_from_slice(
        format!(
            "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        ).as_bytes(),
    );
    out.extend_from_slice(body);
    out
}

fn html_resp(body: &str) -> Vec<u8> {
    let bytes = body.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() + 128);
    out.extend_from_slice(
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            bytes.len()
        )
        .as_bytes(),
    );
    out.extend_from_slice(bytes);
    out
}

fn err_resp(status: &str, msg: impl Into<String>) -> Vec<u8> {
    json_resp(status, &serde_json::json!({"error": msg.into()}))
}

fn valid_name(s: &str) -> bool {
    !s.is_empty() && s.len() <= 128 && !s.chars().any(|c| c.is_control() || c == '/' || c == '\\')
}

fn split_path_query(path: &str) -> (&str, &str) {
    match path.split_once('?') {
        Some((p, q)) => (p, q),
        None => (path, ""),
    }
}

#[must_use] pub fn percent_decode_public(s: &str) -> String { percent_decode(s) }

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (
                (bytes[i + 1] as char).to_digit(16),
                (bytes[i + 2] as char).to_digit(16),
            ) {
                out.push(((hi << 4) | lo) as u8);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

fn query_param(query: &str, key: &str) -> Option<String> {
    for part in query.split('&') {
        if let Some((k, v)) = part.split_once('=') {
            if percent_decode(k) == key {
                return Some(percent_decode(v));
            }
        }
    }
    None
}

fn parse_json<T: for<'de> Deserialize<'de>>(body: &[u8]) -> Result<T, String> {
    serde_json::from_slice(body).map_err(|e| format!("invalid JSON: {e}"))
}

fn material_map(store: &StateStore) -> HashMap<String, Material> {
    rf::load_materials(store, now_ms())
}

fn profile_map(store: &StateStore) -> HashMap<String, WallProfile> {
    rf::load_wall_profiles(store, now_ms())
}

fn floor_map_backend(backend: &UiBackend<'_>) -> Vec<Floorplan> {
    let store = backend.store();
    let now = now_ms();
    let mut map: HashMap<String, Floorplan> = rf::load_floorplans(store, now)
        .into_iter()
        .map(|f| (f.floor.clone(), f))
        .collect();
    if let Some(fleet) = current_fleet(backend) {
        for (floor, fp) in fleet.floorplans {
            map.insert(floor, fp);
        }
    }
    for fp in map.values_mut() {
        floorplan_import::hydrate_floorplan_background(store, fp, now);
    }
    let mut out: Vec<Floorplan> = map.into_values().collect();
    out.sort_by(|a, b| a.floor.cmp(&b.floor));
    out
}

fn find_floor_backend(backend: &UiBackend<'_>, floor: &str) -> Result<Floorplan, String> {
    floor_map_backend(backend)
        .into_iter()
        .find(|f| f.floor == *floor)
        .ok_or_else(|| format!("unknown floor '{floor}'"))
}

fn vlan_names_json(backend: &UiBackend<'_>) -> serde_json::Value {
    let mut map = serde_json::Map::new();
    if let Some(fleet) = current_fleet(backend) {
        for (name, vc) in &fleet.vlans {
            map.insert(vc.vlan_id.to_string(), serde_json::json!(name));
        }
    }
    serde_json::Value::Object(map)
}

fn current_fleet(backend: &UiBackend<'_>) -> Option<crate::fleet::FleetConfig> {
    let text = backend.candidate_text().or(backend.active_text())?;
    crate::fleet::parse_kdl(&text).ok()
}

fn default_site_name(backend: &UiBackend<'_>) -> String {
    if let Some(text) = backend.active_text() {
        if let Ok(f) = crate::fleet::parse_kdl(&text) {
            if f.sites.len() == 1 {
                return f.sites.keys().next().cloned().unwrap_or_default();
            }
        }
    }
    String::new()
}

fn save_floor(backend: &UiBackend<'_>, fp: &Floorplan) -> Result<(), String> {
    let store = backend.store();
    let mut fp = fp.clone();
    // Legacy state-only floorplans carry inline SVG without a content-addressed
    // file reference. Persist the sanitized SVG before writing config so every
    // controller can reload the background from fleet.kdl plus replicated state.
    if fp.background.is_none() {
        if let Some(svg) = fp.image_svg.as_deref() {
            fp.background = Some(floorplan_import::save_svg_background_with_store(store, svg)?);
        }
    } else if let Some(name) = fp.background.clone() {
        if fp.image_svg.is_none() {
            fp.image_svg = floorplan_import::read_svg_background_with_store(store, &name, now_ms());
        }
        if let Some(svg) = fp.image_svg.as_deref() {
            floorplan_import::register_svg_background(store, &name, svg);
        }
    }
    fp.validate()?;
    let json = serde_json::to_string(&fp).map_err(|e| e.to_string())?;
    let id = fp.floor.replace('\\', "\\\\").replace('"', "\\\"");
    backend.set_path(&format!("floorplan.\"{id}\""), &json)
}

#[derive(Debug, Default, Deserialize)]
struct FloorplanPatch {
    name: Option<String>,
    site: Option<String>,
    width_mm: Option<f64>,
    height_mm: Option<f64>,
    image_svg: Option<String>,
    default_wall_profile: Option<String>,
    default_wall_attenuation_db: Option<f64>,
    floor_attenuation_db: Option<f64>,
    holes: Option<Vec<rf::FloorHole>>,
    walls: Option<Vec<Wall>>,
    ap_placements: Option<Vec<ApPlacement>>,
    areas: Option<Vec<rf::AreaPolygon>>,
}

#[derive(Debug, serde::Serialize, Deserialize)]
struct FloorplanImport {
    #[serde(default)]
    format: Option<String>,
    #[serde(default)]
    filename: Option<String>,
    #[serde(default)]
    data: Option<String>,
    #[serde(default)]
    data_base64: Option<String>,
    #[serde(default)]
    options: Option<serde_json::Value>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    scale_mm_per_unit: Option<f64>,
    #[serde(default)]
    width_mm: Option<f64>,
    #[serde(default)]
    height_mm: Option<f64>,
    #[serde(default)]
    default_wall_profile: Option<String>,
    #[serde(default)]
    default_wall_attenuation_db: Option<f64>,
    #[serde(default)]
    floor_attenuation_db: Option<f64>,
    /// For JSON imports, walls may be supplied directly instead of `data`.
    #[serde(default)]
    walls: Option<Vec<Wall>>,
}

fn sync_ap_placement_to_config(
    backend: &UiBackend<'_>, ap: &str, floor: Option<&str>, placement: Option<&ApPlacement>,
) -> Result<(), String> {
    let Some(text) = backend.candidate_text().or(backend.active_text()) else { return Ok(()); };
    let fleet = crate::fleet::parse_kdl(&text).map_err(|e| format!("config parse: {e}"))?;
    if !fleet.aps.iter().any(|a| a.name == ap) { return Ok(()); } // planned/unprovisioned
    let base = format!("ap.{ap}");
    if let Some(p) = placement {
        backend.set_path(&format!("{base}.floor"), floor.unwrap_or(""))?;
        backend.set_path(
            &format!("{base}.position"),
            &format!("{:.0},{:.0}", p.x * 1000.0, p.y * 1000.0),
        )?;
        backend.set_path(&format!("{base}.height"), &format!("{:.0}", p.height_m * 1000.0))?;
        if let Some(az) = p.azimuth_deg.or(p.facing_deg) {
            backend.set_path(&format!("{base}.azimuth"), &az.to_string())?;
        }
        if let Some(el) = p.elevation_deg {
            backend.set_path(&format!("{base}.elevation"), &el.to_string())?;
        }
        if let Some(tx) = p.tx_power_dbm {
            backend.set_path(&format!("{base}.txpower"), &tx.to_string())?;
        }
        if let Some(g) = p.antenna_gain_dbi {
            backend.set_path(&format!("{base}.antenna-gain"), &g.to_string())?;
        }
        if let Some(profile) = p.antenna_profile.as_deref().filter(|v| !v.is_empty()) {
            backend.set_path(&format!("{base}.antenna-profile"), profile)?;
        } else {
            let _ = backend.delete_path(&format!("{base}.antenna-profile"));
        }
    } else {
        for field in ["floor", "position", "height", "azimuth", "elevation", "txpower", "antenna-gain", "antenna-profile"] {
            let _ = backend.delete_path(&format!("{base}.{field}"));
        }
    }
    Ok(())
}

fn apply_patch(fp: &mut Floorplan, patch: FloorplanPatch) -> Result<(), String> {
    if let Some(v) = patch.name { fp.name = v; }
    if let Some(v) = patch.site { fp.site = v; }
    if let Some(v) = patch.width_mm { fp.width_m = v / 1000.0; }
    if let Some(v) = patch.height_mm { fp.height_m = v / 1000.0; }
    if let Some(v) = patch.image_svg {
        let safe = floorplan_import::sanitize_svg(&v)?;
        fp.background = Some(floorplan_import::save_svg_background(&safe)?);
        fp.image_svg = Some(safe);
    }
    if let Some(v) = patch.default_wall_profile { fp.default_wall_profile = Some(v); }
    if let Some(v) = patch.default_wall_attenuation_db { fp.default_wall_attenuation_db = v; }
    if let Some(v) = patch.floor_attenuation_db { fp.floor_attenuation_db = v; }
    if let Some(v) = patch.holes { fp.holes = v; }
    if let Some(v) = patch.walls { fp.walls = v; }
    if let Some(v) = patch.ap_placements { fp.ap_placements = v; }
    if let Some(v) = patch.areas { fp.areas = v; }
    Ok(())
}

/// Insert or replace the polygon boundary for one named area on a floorplan.
fn upsert_area_polygon(fp: &mut Floorplan, area: &str, points: Vec<rf::Point2>) {
    fp.areas.retain(|a| a.area != area);
    fp.areas.push(rf::AreaPolygon { area: area.to_string(), points });
}

/// APs whose placement on this floor falls inside the named area polygon.
fn aps_in_area_polygon(fp: &Floorplan, area: &str) -> Vec<String> {
    let Some(poly) = fp.areas.iter().find(|a| a.area == area) else { return Vec::new() };
    let mut out: Vec<String> = fp
        .ap_placements
        .iter()
        .filter(|p| !p.ap.is_empty() && poly.contains(p.x, p.y))
        .map(|p| p.ap.clone())
        .collect();
    out.sort();
    out.dedup();
    out
}

fn radio_profile_for_band(fleet: &crate::fleet::FleetConfig, ap: &crate::fleet::ApConfig, band: &str) -> Option<String> {
    let mut name = None;
    for g in &ap.groups {
        if let Some(group) = fleet.groups.get(g) {
            let v = match band {
                "2g" => &group.radio_profile_2g,
                "5g" => &group.radio_profile_5g,
                "6g" => &group.radio_profile_6g,
                _ => &None,
            };
            name.clone_from(v);
        }
    }
    let v = match band {
        "2g" => &ap.radio_profile_2g,
        "5g" => &ap.radio_profile_5g,
        "6g" => &ap.radio_profile_6g,
        _ => &None,
    };
    if let Some(v) = v { name = Some(v.clone()); }
    name
}

/// Build per-AP/per-band RF inputs from floorplan placements and live fleet
/// state. Fleet `floor`/`position` values are used as a fallback when an AP
/// has not been placed in the floorplan editor yet.
fn ap_effective_country(fleet: &crate::fleet::FleetConfig, ap: &crate::fleet::ApConfig) -> Option<String> {
    crate::fleet::effective_country(fleet, ap).ok()
}

fn planned_ap_map(store: &StateStore) -> HashMap<String, PlannedAp> {
    let mut out = HashMap::new();
    for (client, field, value) in store.control_prefix_entries("planned_ap:", now_ms()) {
        if field == "config" {
            if let Some(name) = client.strip_prefix("planned_ap:") {
                if let Ok(mut pa) = serde_json::from_value::<PlannedAp>(value) {
                    pa.name = name.to_string();
                    out.insert(name.to_string(), pa);
                }
            }
        }
    }
    out
}

/// Floorplan AP placements, with the fleet `floor`/`position` fallback for
/// APs that only carry coordinates in fleet.kdl. Shared by the RF planner
/// inputs and the 11k neighbor-report geometry.
pub(crate) fn ap_placements_with_fallback(
    _snap: &[crate::StateUpdate],
    fleet_aps: impl std::borrow::Borrow<HashMap<String, serde_json::Value>>,
    floors: &[Floorplan],
) -> HashMap<String, (String, ApPlacement)> {
        let fleet_aps = fleet_aps.borrow();
    let mut placements: HashMap<String, (String, ApPlacement)> = HashMap::new();
    for fp in floors {
        for p in &fp.ap_placements {
            placements.insert(p.ap.clone(), (fp.floor.clone(), p.clone()));
        }
    }
    // Fallback from fleet floor/position for APs without explicit placement.
    for (name, fv) in fleet_aps {
        if placements.contains_key(name) { continue; }
        let floor = fv.get("floor").and_then(|v| v.as_str()).unwrap_or("").to_string();
        if floor.is_empty() { continue; }
        let pos = fv.get("position").and_then(|v| v.as_str()).unwrap_or("");
        let parts: Vec<&str> = pos.split([',', ' ']).filter(|s| !s.is_empty()).collect();
        let (x, y) = if parts.len() >= 2 {
            match (parts[0].parse::<f64>(), parts[1].parse::<f64>()) {
                (Ok(x), Ok(y)) => (x / 1000.0, y / 1000.0),
                _ => continue,
            }
        } else { continue };
        placements.insert(name.clone(), (floor, ApPlacement {
            ap: name.clone(), x, y,
            height_m: fv.get("height").and_then(serde_json::Value::as_f64).unwrap_or(3000.0) / 1000.0,
            facing_deg: fv.get("facing").and_then(serde_json::Value::as_f64),
            azimuth_deg: fv.get("azimuth").and_then(serde_json::Value::as_f64).or_else(|| fv.get("facing").and_then(serde_json::Value::as_f64)),
            elevation_deg: fv.get("elevation").and_then(serde_json::Value::as_f64),
            tx_power_dbm: fv.get("txpower").and_then(serde_json::Value::as_f64),
            antenna_gain_dbi: fv.get("antenna_gain").and_then(serde_json::Value::as_f64),
            antenna_profile: fv.get("antenna_profile").and_then(|v| v.as_str()).map(String::from),
        }));
    }
    placements
}

/// Floorplan placements + fleet fallback in one call, for callers outside
/// the RF path (11k neighbor geometry).
pub(crate) fn ap_placements_snapshot(
    store: &StateStore,
    at: u64,
) -> HashMap<String, (String, ApPlacement)> {
    let mut fleet_aps: HashMap<String, serde_json::Value> = HashMap::new();
    for name in store.ap_names() {
        if let Some(v) = store.get(
            &StateKey::UserField {
                client: format!("ap:{name}"),
                field: "fleet".into(),
            },
            at,
        ) {
            fleet_aps.insert(name, v);
        }
    }
    let floors = crate::rf::load_floorplans(store, at);
    ap_placements_with_fallback(&[], fleet_aps, &floors)
}

fn gather_ap_inputs(store: &StateStore, floors: &[Floorplan], fleet: Option<&crate::fleet::FleetConfig>) -> Vec<ApRfInput> {
    let snap = store.snapshot(now_ms());
    let mut fleet_aps: HashMap<String, serde_json::Value> = HashMap::new();
    let mut ap_profiles: HashMap<String, Vec<serde_json::Value>> = HashMap::new();
    for u in &snap {
        if let StateKey::UserField { client, field } = &u.key {
            if let Some(name) = client.strip_prefix("ap:") {
                if field == "fleet" {
                    fleet_aps.insert(name.to_string(), u.value.clone());
                } else if field.starts_with("profile:") {
                    ap_profiles.entry(name.to_string()).or_default().push(u.value.clone());
                }
            }
        }
    }
    let placements = ap_placements_with_fallback(&snap, fleet_aps.clone(), floors);
    let planned = planned_ap_map(store);
    let mut out = Vec::new();
    for (ap, (floor, p)) in placements {
        // Config is authoritative when it sets a profile (including changes
        // made through the CLI); otherwise fall back to the floorplan record.
        let profile_name = fleet
            .and_then(|f| f.aps.iter().find(|a| a.name == ap))
            .and_then(|a| a.antenna_profile.clone())
            .or_else(|| p.antenna_profile.clone());
        let parsed_profile = profile_name.as_deref().and_then(rf::AntennaProfile::parse);
        let default_gain = parsed_profile.map_or(3.0, super::rf::AntennaProfile::default_gain_dbi);
        let default_elevation = parsed_profile.map_or(-90.0, super::rf::AntennaProfile::default_elevation_deg);
        if let Some(pa) = planned.get(&ap) {
            let mut allowed: HashMap<String, Vec<u32>> = HashMap::new();
            let mut site_name: Option<String> = None;
            if let Some(fleet) = fleet {
                for gname in &pa.groups {
                    if let Some(g) = fleet.groups.get(gname) {
                        if let Some(s) = &g.site { site_name = Some(s.clone()); }
                        for (band, list) in [("2g", &g.allowed_channels_2g), ("5g", &g.allowed_channels_5g), ("6g", &g.allowed_channels_6g)] {
                            if !list.is_empty() { allowed.insert(band.to_string(), list.clone()); }
                        }
                    }
                }
            }
            let country = fleet.and_then(|f| {
                if let Some(s) = site_name.as_ref().and_then(|n| f.sites.get(n)) {
                    s.country.clone()
                } else if f.sites.len() == 1 {
                    f.sites.values().next().and_then(|s| s.country.clone())
                } else { None }
            });
            for r in &pa.radios {
                out.push(ApRfInput {
                    ap: ap.clone(), floor: floor.clone(), x: p.x, y: p.y,
                    height_m: p.height_m,
                    azimuth_deg: p.azimuth_deg.or(p.facing_deg),
                    elevation_deg: p.elevation_deg.or(Some(default_elevation)),
                    tx_power_dbm: p.tx_power_dbm.or(r.tx_power_dbm).unwrap_or(20.0),
                    antenna_gain_dbi: p.antenna_gain_dbi.or(r.antenna_gain_dbi).unwrap_or(default_gain),
                    antenna_profile: profile_name.clone(),
                    band: r.band.clone(), channel: r.channel, htmode: r.htmode.clone(),
                    country: country.clone(),
                    allowed_channels: allowed.get(&r.band).cloned().unwrap_or_default(),
                });
            }
            continue;
        }
        let profiles = ap_profiles.get(&ap).cloned().unwrap_or_default();
        let fleet_country = fleet_aps.get(&ap)
            .and_then(|v| v.get("country"))
            .and_then(|v| v.as_str())
            .map(String::from);
        let mut bands_seen = Vec::new();
        for pf in &profiles {
            let band = pf.get("band").and_then(|v| v.as_str()).unwrap_or("").to_string();
            if band.is_empty() || bands_seen.contains(&band) { continue; }
            bands_seen.push(band.clone());
            let channel = pf.get("channel").and_then(serde_json::Value::as_u64).map(|v| v as u32);
            let txpower = p.tx_power_dbm.or_else(|| pf.get("txpower").and_then(serde_json::Value::as_i64).map(|v| v as f64)).unwrap_or(20.0);
            let gain = p.antenna_gain_dbi.unwrap_or(default_gain);
            let htmode = pf.get("htmode").and_then(|v| v.as_str()).map(String::from);
            let country = pf.get("country").and_then(|v| v.as_str()).map(String::from)
                .or_else(|| fleet_country.clone());
            let allowed_channels: Vec<u32> = pf.get("allowed_channels")
                .and_then(|v| v.as_array())
                .map(|arr| arr.iter().filter_map(|x| x.as_u64().map(|n| n as u32)).collect())
                .unwrap_or_default();
            out.push(ApRfInput {
                ap: ap.clone(), floor: floor.clone(), x: p.x, y: p.y,
                height_m: p.height_m,
                azimuth_deg: p.azimuth_deg.or(p.facing_deg),
                elevation_deg: p.elevation_deg.or(Some(default_elevation)),
                tx_power_dbm: txpower, antenna_gain_dbi: gain, antenna_profile: profile_name.clone(),
                band, channel, htmode, country, allowed_channels,
            });
        }
        if bands_seen.is_empty() {
            for band in ["2g", "5g"] {
                out.push(ApRfInput {
                    ap: ap.clone(), floor: floor.clone(), x: p.x, y: p.y,
                    height_m: p.height_m,
                    azimuth_deg: p.azimuth_deg.or(p.facing_deg),
                    elevation_deg: p.elevation_deg.or(Some(default_elevation)),
                    tx_power_dbm: p.tx_power_dbm.unwrap_or(20.0),
                    antenna_gain_dbi: p.antenna_gain_dbi.unwrap_or(default_gain), antenna_profile: profile_name.clone(),
                    band: band.to_string(), channel: None, htmode: None,
                    country: fleet_country.clone(), allowed_channels: Vec::new(),
                });
            }
        }
    }
    out.sort_by(|a, b| a.ap.cmp(&b.ap).then(a.band.cmp(&b.band)));
    out
}

async fn apply_plan_to_candidate(backend: &UiBackend<'_>, plan: &rf::RfPlan, redact_diff: bool) -> Result<serde_json::Value, String> {
    let planned = planned_ap_map(backend.store());
    let mut planned_updates: HashMap<String, PlannedAp> = HashMap::new();
    let mut real_changes: Vec<&rf::RfChange> = Vec::new();
    let text_opt = backend.candidate_text().or(backend.active_text());
    let fleet = match &text_opt {
        Some(text) => Some(crate::fleet::parse_kdl(text).map_err(|e| format!("active config parse: {e}"))?),
        None => None,
    };
    for ch in &plan.changes {
        if let Some(pa) = planned.get(&ch.ap) {
            let Some(radio) = pa.radios.iter().find(|r| r.band == ch.band) else {
                return Err(format!("planned AP '{}' radio '{}' not found", ch.ap, ch.band));
            };
            crate::rf::validate_channel_for_width(&ch.band, radio.htmode.as_deref(), radio.country.as_deref(), ch.recommended_channel)
                .map_err(|e| format!("planned AP '{}' radio '{}': {e}", ch.ap, ch.band))?;
            if !ch.recommended_txpower_dbm.is_finite() || ch.recommended_txpower_dbm < 0.0 || ch.recommended_txpower_dbm > 33.0 {
                return Err(format!("planned AP '{}' radio '{}': txpower {:.1} out of range (0..33 dBm)", ch.ap, ch.band, ch.recommended_txpower_dbm));
            }
            let updated = planned_updates.entry(ch.ap.clone()).or_insert_with(|| pa.clone());
            if let Some(r) = updated.radios.iter_mut().find(|r| r.band == ch.band) {
                r.channel = Some(ch.recommended_channel);
                r.tx_power_dbm = Some(ch.recommended_txpower_dbm);
            }
            continue;
        }
        let Some(fleet) = &fleet else { return Err(format!("AP '{}' not found in configuration", ch.ap)); };
        let Some(ap) = fleet.aps.iter().find(|a| a.name == ch.ap) else {
            return Err(format!("AP '{}' not found in configuration", ch.ap));
        };
        let Some(old_name) = radio_profile_for_band(fleet, ap, &ch.band) else {
            return Err(format!("AP '{}' radio '{}' has no radio-profile", ch.ap, ch.band));
        };
        let old = fleet.radio_profiles.get(&old_name)
            .ok_or_else(|| format!("AP '{}' radio '{}': missing radio-profile '{}'", ch.ap, ch.band, old_name))?;
        let ov = match ch.band.as_str() {
            "2g" => ap.radio_overrides_2g.as_ref(),
            "5g" => ap.radio_overrides_5g.as_ref(),
            "6g" => ap.radio_overrides_6g.as_ref(),
            _ => None,
        };
        let htmode = ov.and_then(|o| o.htmode.clone())
            .or_else(|| old.htmode.clone())
            .or_else(|| old.channel_width.map(|w| format!("HE{w}")));
        let country = ap_effective_country(fleet, ap);
        crate::rf::validate_channel_for_width(&ch.band, htmode.as_deref(), country.as_deref(), ch.recommended_channel)
            .map_err(|e| format!("AP '{}' radio '{}': {e}", ch.ap, ch.band))?;
        if !ch.recommended_txpower_dbm.is_finite() || ch.recommended_txpower_dbm < 0.0 || ch.recommended_txpower_dbm > 33.0 {
            return Err(format!("AP '{}' radio '{}': txpower {:.1} out of range (0..33 dBm)", ch.ap, ch.band, ch.recommended_txpower_dbm));
        }
        real_changes.push(ch);
    }
    let previous = backend.candidate_text();
    let result = async {
        if !real_changes.is_empty() {
            fleet.as_ref().ok_or("no active or candidate configuration")?;
            for ch in &real_changes {
                // AP-specific channel/TX settings override the shared
                // radio-profile; never clone a radio-profile per AP.
                let base = format!("ap.{}.radio.{}", ch.ap, ch.band);
                backend.set_path(&format!("{base}.channel"), &ch.recommended_channel.to_string())?;
                let tx = ch.recommended_txpower_dbm.round() as i32;
                backend.set_path(&format!("{base}.txpower"), &tx.to_string())?;
            }
            backend.check_candidate()?;
        }
        for (name, pa) in &planned_updates {
            let v = serde_json::to_value(pa).map_err(|e| e.to_string())?;
            backend.set_state(format!("planned_ap:{name}"), "config", v, None);
        }
        if real_changes.is_empty() {
            Ok(serde_json::json!({
                "status": "planned_updated",
                "changes": plan.changes.len(),
                "diff": "",
            }))
        } else {
            Ok(serde_json::json!({
                "status": "candidate_updated",
                "changes": plan.changes.len(),
                "diff": backend.compare_with(redact_diff).unwrap_or_default(),
            }))
        }
    }.await;
    if result.is_err() && !real_changes.is_empty() {
        if let Some(prev) = previous {
            let _ = backend.load_override(&prev);
        } else {
            backend.discard();
        }
    }
    result
}
fn queue_locate_requests(
    backend: &UiBackend<'_>,
    canonical: &str,
    serving_ap: &str,
    serving_iface: Option<&str>,
) -> Vec<(String, String)> {
    let store = backend.store();
    let now = now_ms();
    let placements = ap_placements_snapshot(store, now);
    let positions: std::collections::HashMap<String, (String, f64, f64)> = placements
        .iter()
        .map(|(name, (floor, p))| (name.clone(), (floor.clone(), p.x, p.y)))
        .collect();
    let floor_z: std::collections::HashMap<String, f64> = crate::rf::load_floorplans(store, now)
        .iter()
        .map(|f| (f.floor.clone(), crate::rf::floor_number(f)))
        .collect();
    let responders = serving_iface
        .map(|ifname| crate::neighbor::range_responders_for(
            store, serving_ap, ifname, &positions, &floor_z, now))
        .unwrap_or_default();
    let mut req = serde_json::json!({
        "mac": canonical,
        "seq": now,
        "request_beacon": true,
        "request_ranging": !responders.is_empty(),
        "request_bearing": true,
        "min_range_responders": responders.len().min(crate::neighbor::MAX_RANGE_RESPONDERS),
        "range_responders": responders,
    });
    if let Some(iface) = serving_iface {
        req["iface"] = serde_json::json!(iface);
    }
    backend.set_state(format!("ap:{serving_ap}"), "loc_req", req, Some(120_000));
    let mut queued = vec![(serving_ap.to_string(), serving_iface.unwrap_or("").to_string())];
    let Some(iface) = serving_iface else { return queued };
    let Some(serving_bss) = crate::neighbor::ap_bss(store, serving_ap, now)
        .into_iter()
        .find(|b| b.iface == iface)
    else {
        return queued;
    };
    for (ap, bsses) in crate::neighbor::all_ap_bss(store, now) {
        if ap == serving_ap {
            continue;
        }
        let Some(peer) = bsses.into_iter().find(|b| {
            !b.bssid.is_empty()
                && b.ssid == serving_bss.ssid
                && b.channel == serving_bss.channel
                && b.op_class == serving_bss.op_class
        }) else {
            continue;
        };
        let peer_req = serde_json::json!({
            "mac": canonical,
            "seq": now,
            "iface": peer.iface,
            "request_beacon": false,
            "request_ranging": false,
            "request_bearing": true,
            "min_range_responders": 0,
            "range_responders": [],
        });
        backend.set_state(format!("ap:{ap}"), "loc_req", peer_req, Some(120_000));
        queued.push((ap, peer.iface));
    }
    queued
}

pub async fn route_ui(
    backend: &UiBackend<'_>,
    method: &str,
    path: &str,
    body: &[u8],
) -> Vec<u8> {
    Box::pin(route_ui_mode(backend, method, path, body, false)).await
}

/// UI routes for an authenticated session; redacted roles get redacted diffs.
pub async fn route_ui_for_role(
    backend: &UiBackend<'_>,
    method: &str,
    path: &str,
    body: &[u8],
    redact_diffs: bool,
) -> Vec<u8> {
    Box::pin(route_ui_mode(backend, method, path, body, redact_diffs)).await
}

async fn route_ui_mode(
    backend: &UiBackend<'_>,
    method: &str,
    path: &str,
    body: &[u8],
    redact_diffs: bool,
) -> Vec<u8> {
    let store = backend.store();
    let (path_only, query) = split_path_query(path);
    let decoded_path = percent_decode(path_only);
    if method == "GET" && (decoded_path == "/ui" || decoded_path == "/ui/") {
        return html_resp(UI_HTML);
    }
    let segs: Vec<&str> = decoded_path.trim_matches('/').split('/').collect();
    // /v1/ui/...
    if segs.len() < 3 || segs[0] != "v1" || segs[1] != "ui" {
        return err_resp("404 Not Found", "unknown ui route");
    }
    let tail = &segs[2..];
    match (method, tail) {
        ("GET", ["overview"]) => {
            let mut v = serde_json::to_value(crate::telemetry::overview(store, now_ms())).unwrap_or_default();
            // Optional server-side client filter (MAC/user/identity/SSID/AP
            // substring) so fleets larger than the payload cap stay searchable.
            if let Some(q) = query_param(query, "q").filter(|q| !q.is_empty()) {
                let needle = q.to_lowercase();
                if let Some(users) = v.get_mut("users").and_then(|u| u.as_array_mut()) {
                    users.retain(|u| {
                        ["mac", "user", "outer_identity", "ssid", "ipv4", "ipv6", "ap"]
                            .iter()
                            .any(|k| u.get(k).and_then(|x| x.as_str()).is_some_and(|s| s.to_lowercase().contains(&needle)))
                    });
                }
            }
            if let Some(o) = v.as_object_mut() {
                o.insert("vlan_names".into(), vlan_names_json(backend));
            }
            json_resp("200 OK", &v)
        }
        ("GET", ["dashboard"]) => {
            let range = query_param(query, "range").and_then(|v| v.parse::<u64>().ok()).unwrap_or(3600);
            let data = crate::telemetry::dashboard(store, now_ms(), range).await;
            let mut v = serde_json::to_value(data).unwrap_or_default();
            if let Some(o) = v.as_object_mut() {
                o.insert("vlan_names".into(), vlan_names_json(backend));
            }
            json_resp("200 OK", &v)
        }
        ("GET", ["ap", name]) => {
            if !valid_name(name) { return err_resp("400 Bad Request", "invalid ap"); }
            let range = query_param(query, "range").and_then(|v| v.parse::<u64>().ok()).unwrap_or(3600);
            let detail = crate::telemetry::ap_detail(store, name, now_ms(), range).await;
            let mut v = serde_json::to_value(detail).unwrap_or_default();
            if let Some(o) = v.as_object_mut() {
                o.insert("vlan_names".into(), vlan_names_json(backend));
            }
            json_resp("200 OK", &v)
        }
        ("GET", ["sta-history"]) => {
            let range = query_param(query, "range").and_then(|v| v.parse::<u64>().ok()).unwrap_or(86_400);
            let q = query_param(query, "q").unwrap_or_default();
            let mut v = crate::telemetry::sta_history(store, range, &q).await;
            if let Some(o) = v.as_object_mut() {
                o.insert("vlan_names".into(), vlan_names_json(backend));
            }
            json_resp("200 OK", &v)
        }
        ("POST", ["locate", mac]) => {
            // Locate button: ask the client's serving AP to run an 11k
            // beacon report measurement. The fix matures as reports land.
            if !valid_name(mac) { return err_resp("400 Bad Request", "invalid mac"); }
            let canonical = match crate::ha::parse_mac(mac) {
                Ok(m) => crate::splitmac::mac_str(&m),
                Err(_) => return err_resp("400 Bad Request", "invalid mac"),
            };
            let serving_ap = store
                .get(
                    &StateKey::UserField { client: canonical.clone(), field: "ap".into() },
                    now_ms(),
                )
                .and_then(|v| v.as_str().map(String::from));
            let Some(ap) = serving_ap.filter(|a| !a.is_empty()) else {
                return err_resp("404 Not Found", "client has no serving AP");
            };
            let iface = store
                .get(
                    &StateKey::UserField { client: canonical.clone(), field: "iface".into() },
                    now_ms(),
                )
                .and_then(|v| v.as_str().map(String::from));
            let queued = queue_locate_requests(backend, &canonical, &ap, iface.as_deref());
            let aps: Vec<String> = queued.into_iter().map(|(a, _)| a).collect();
            json_resp("200 OK", &serde_json::json!({"ok": true, "ap": ap, "aps": aps}))
        }
        ("GET", ["locate", mac]) => {
            if !valid_name(mac) { return err_resp("400 Bad Request", "invalid mac"); }
            let Ok(m) = crate::ha::parse_mac(mac) else {
                return err_resp("400 Bad Request", "invalid mac");
            };
            let canonical = crate::splitmac::mac_str(&m);
            let now = now_ms();
            let obs = crate::locate::client_observations(store, &canonical, now);
            let ranges = crate::locate::client_range_observations(store, &canonical, now);
            let bearings = crate::locate::client_bearing_observations(store, &canonical, now);
            let bearing_vectors = crate::locate::client_bearing_vectors(store, &canonical, now);
            let serving_ap = store
                .get(
                    &StateKey::UserField { client: canonical.clone(), field: "ap".into() },
                    now,
                )
                .and_then(|v| v.as_str().map(String::from));
            let ap_rssi_dbm = crate::telemetry::latest_station_signal(&canonical).await;
            let anchor_rows = crate::locate::client_anchor_rows(
                store,
                &canonical,
                now,
                serving_ap.as_deref(),
                ap_rssi_dbm,
            );
            let anchors = crate::locate::anchor_table(store, now);
            let mut fix = crate::locate::localize_with_bearings(store, &obs, &ranges, &bearings, now)
                .or_else(|| crate::locate::laterate(&obs, &anchors));
            let mut coarse = false;
            if fix.is_none() {
                // Clients without 11k support never produce beacon reports.
                // After one AP poll interval, fall back to the serving AP's
                // floorplan position as a deliberately coarse fix.
                if let Some(ap) = serving_ap {
                    let req = store.get(
                        &StateKey::UserField { client: format!("ap:{ap}"), field: "loc_req".into() },
                        now,
                    );
                    let req_age = req.as_ref().and_then(|r| {
                        if r.get("mac").and_then(|v| v.as_str()) == Some(canonical.as_str()) {
                            r.get("seq").and_then(serde_json::Value::as_u64)
                                .map(|seq| now.saturating_sub(seq))
                        } else {
                            None
                        }
                    });
                    if req_age.is_some_and(|a| (35_000..=120_000).contains(&a)) {
                        if let Some((floor, p)) = crate::ui::ap_placements_snapshot(store, now).get(&ap) {
                            let band = store
                                .get(
                                    &StateKey::UserField { client: canonical.clone(), field: "band".into() },
                                    now,
                                )
                                .and_then(|v| v.as_str().map(String::from));
                            let pl_1m = match band.as_deref() {
                                Some("5g") => 46.0,
                                Some("6g") => 48.0,
                                _ => 40.0,
                            };
                            let gain = p.antenna_gain_dbi.unwrap_or_else(|| {
                                p.antenna_profile.as_deref()
                                    .and_then(rf::AntennaProfile::parse)
                                    .map_or(3.0, super::rf::AntennaProfile::default_gain_dbi)
                            });
                            let eirp = p.tx_power_dbm.unwrap_or(20.0) + gain;
                            let radius_m = match ap_rssi_dbm {
                                Some(rssi) => crate::locate::rssi_range_m(rssi, eirp, pl_1m)
                                    .map_or(20.0, crate::locate::rssi_outer_radius_m),
                                None => 20.0,
                            };
                            fix = Some(crate::locate::Fix {
                                floor: floor.clone(),
                                x: p.x,
                                y: p.y,
                                radius_m,
                                anchors: vec![ap.clone()],
                                region: Vec::new(),
                                wall_aware: false,
                            });
                            coarse = true;
                        }
                    }
                }
            }
            json_resp(
                "200 OK",
                &serde_json::json!({
                    "mac": canonical,
                    "observed": obs.len(),
                    "ranges": ranges.len(),
                    "bearings": bearings.len(),
                    "bearing_vectors": bearing_vectors,
                    "anchor_rows": anchor_rows,
                    "fix": fix,
                    "coarse": coarse,
                }),
            )
        }
        ("GET", ["blacklist"]) => {
            let entries = crate::users::blacklist_entries(store, now_ms());
            json_resp("200 OK", &serde_json::json!({"entries": entries}))
        }
        ("POST", ["sta", mac, "kick"]) => {
            let Ok(canonical) = crate::users::normalize_mac(mac) else {
                return err_resp("400 Bad Request", "invalid mac");
            };
            match backend.client_action("kick", &canonical, None) {
                Ok(v) => json_resp("200 OK", &v),
                Err(e) => err_resp("502 Bad Gateway", e),
            }
        }
        ("POST", ["sta", mac, "reauth"]) => {
            let Ok(canonical) = crate::users::normalize_mac(mac) else {
                return err_resp("400 Bad Request", "invalid mac");
            };
            match backend.client_action("reauth", &canonical, None) {
                Ok(v) => json_resp("200 OK", &v),
                Err(e) => err_resp("502 Bad Gateway", e),
            }
        }
        ("POST", ["sta", mac, "blacklist"]) => {
            let Ok(canonical) = crate::users::normalize_mac(mac) else {
                return err_resp("400 Bad Request", "invalid mac");
            };
            #[derive(Deserialize)]
            struct BlacklistReq { #[serde(default)] reason: Option<String> }
            let req: BlacklistReq = if body.is_empty() {
                BlacklistReq { reason: None }
            } else {
                match parse_json(body) {
                    Ok(r) => r,
                    Err(e) => return err_resp("400 Bad Request", e),
                }
            };
            match backend.client_action("blacklist", &canonical, req.reason.as_deref()) {
                Ok(v) => json_resp("200 OK", &v),
                Err(e) => err_resp("502 Bad Gateway", e),
            }
        }
        ("DELETE", ["sta", mac, "blacklist"]) => {
            let Ok(canonical) = crate::users::normalize_mac(mac) else {
                return err_resp("400 Bad Request", "invalid mac");
            };
            match backend.client_action("unblacklist", &canonical, None) {
                Ok(v) => json_resp("200 OK", &v),
                Err(e) => err_resp("502 Bad Gateway", e),
            }
        }
        ("GET", ["sta", mac]) => {
            if !valid_name(mac) { return err_resp("400 Bad Request", "invalid mac"); }
            let range = query_param(query, "range").and_then(|v| v.parse::<u64>().ok()).unwrap_or(900);
            let limit = query_param(query, "limit").and_then(|v| v.parse::<u64>().ok()).unwrap_or(2000);
            let detail = crate::telemetry::sta_detail(store, mac, range, limit).await;            let mut v = serde_json::to_value(detail).unwrap_or_default();
            let entry = crate::users::blacklist_entry_for(store, mac, now_ms());
            if let Some(o) = v.as_object_mut() {
                o.insert("blacklisted".into(), serde_json::json!(entry.is_some()));
                o.insert("blacklist".into(), serde_json::to_value(entry).unwrap_or(serde_json::Value::Null));
                o.insert("vlan_names".into(), vlan_names_json(backend));
            }
            json_resp("200 OK", &v)
        }
        ("GET", ["materials"]) => {
            let mut mats: Vec<Material> = material_map(store).into_values().collect();
            mats.sort_by(|a, b| a.id.cmp(&b.id));
            json_resp("200 OK", &serde_json::json!({"materials": mats}))
        }
        ("POST", ["materials", id]) => {
            if !valid_name(id) { return err_resp("400 Bad Request", "invalid material id"); }
            let mut mat: Material = match parse_json(body) {
                Ok(m) => m, Err(e) => return err_resp("400 Bad Request", e),
            };
            mat.id = (*id).to_string();
            if let Err(e) = rf::validate_material(&mat) { return err_resp("400 Bad Request", e); }
            backend.set_state(format!("material:{id}"), "config", serde_json::to_value(&mat).unwrap_or_default(), None);
            json_resp("200 OK", &serde_json::json!({"material": mat}))
        }
        ("GET", ["wall-profiles"]) => {
            let mut profs: Vec<WallProfile> = profile_map(store).into_values().collect();
            profs.sort_by(|a, b| a.name.cmp(&b.name));
            json_resp("200 OK", &serde_json::json!({"profiles": profs}))
        }
        ("POST", ["wall-profiles", name]) => {
            if !valid_name(name) { return err_resp("400 Bad Request", "invalid profile name"); }
            let mut prof: WallProfile = match parse_json(body) {
                Ok(p) => p, Err(e) => return err_resp("400 Bad Request", e),
            };
            prof.name = (*name).to_string();
            let mats = material_map(store);
            if let Err(e) = rf::validate_profile(&prof, &mats) { return err_resp("400 Bad Request", e); }
            backend.set_state(format!("wallprofile:{name}"), "config", serde_json::to_value(&prof).unwrap_or_default(), None);
            json_resp("200 OK", &serde_json::json!({"profile": prof}))
        }
        ("DELETE", ["wall-profiles", name]) => {
            if !valid_name(name) { return err_resp("400 Bad Request", "invalid profile name"); }
            backend.clear_state(format!("wallprofile:{name}"), "config");
            json_resp("200 OK", &serde_json::json!({"ok": true, "reset": true}))
        }
        ("GET", ["floorplans", floor, "verify", "progress"]) => {
            let now = now_ms();
            if !crate::rf::load_floorplans(store, now).iter().any(|f| f.floor == *floor) {
                return err_resp("404 Not Found", "unknown floor");
            }
            let progress = crate::locate::floor_verify_progress(store, floor, now);
            json_resp("200 OK", &serde_json::to_value(progress).unwrap_or_default())
        }
        ("POST", ["floorplans", floor, "verify"]) => {
            let now = now_ms();
            if !crate::rf::load_floorplans(store, now).iter().any(|f| f.floor == *floor) {
                return err_resp("404 Not Found", "unknown floor");
            }
            let placements = ap_placements_snapshot(store, now);
            let all_bss = crate::neighbor::all_ap_bss(store, now);
            // One representative BSSID per AP radio (op-class/channel), not
            // every BSS on the radio.
            let mut radios: std::collections::HashMap<(String, u32, u32), String> =
                std::collections::HashMap::new();
            for (ap, bsses) in &all_bss {
                if !placements.get(ap).is_some_and(|(fl, _)| fl == floor) {
                    continue;
                }
                for b in bsses {
                    if b.bssid.is_empty() || b.channel == 0 || b.op_class == 0 {
                        continue;
                    }
                    let key = (ap.clone(), b.op_class, b.channel);
                    let bssid = b.bssid.to_ascii_lowercase();
                    radios.entry(key)
                        .and_modify(|cur| {
                            if bssid < *cur {
                                *cur = bssid.clone();
                            }
                        })
                        .or_insert(bssid);
                }
            }
            let mut aps = Vec::new();
            for (ap, (fl, _)) in &placements {
                if fl != *floor {
                    continue;
                }
                let mut targets: Vec<String> = Vec::new();
                for ((obs_ap, op, ch), _) in &radios {
                    if obs_ap != ap {
                        continue;
                    }
                    for ((other_ap, oop, och), bssid) in &radios {
                        if other_ap != ap && oop == op && och == ch && !targets.contains(bssid) {
                            targets.push(bssid.clone());
                        }
                    }
                }
                if targets.is_empty() {
                    continue;
                }
                targets.sort();
                // Agent protocol carries at most 16 range responders/targets.
                targets.truncate(16);
                let mac = targets[0].clone();
                let extra: Vec<String> = targets.iter().skip(1).cloned().collect();
                let req = serde_json::json!({
                    "mac": mac,
                    "seq": now,
                    "iface": "",
                    "request_beacon": false,
                    "request_ranging": false,
                    "request_bearing": true,
                    "min_range_responders": 0,
                    "range_responders": extra,
                });
                backend.set_state(format!("ap:{ap}"), "loc_req", req, Some(120_000));
                aps.push(ap.clone());
            }
            aps.sort();
            json_resp("200 OK", &serde_json::json!({"ok": true, "aps": aps, "bands": "all", "bidirectional": true}))
        }
        ("POST", ["floorplans", floor, "calibration-channels"]) => {
            let now = now_ms();
            if !crate::rf::load_floorplans(store, now).iter().any(|f| f.floor == *floor) {
                return err_resp("404 Not Found", "unknown floor");
            }
            #[derive(Deserialize)]
            struct CalChannelsReq { #[serde(default)] confirm: bool }
            let req: CalChannelsReq = match parse_json(body) {
                Ok(r) => r,
                Err(e) => return err_resp("400 Bad Request", e),
            };
            if !req.confirm {
                return err_resp("400 Bad Request", "explicit confirm=true required");
            }
            let placements = ap_placements_snapshot(store, now);
            let text_opt = backend.candidate_text().or(backend.active_text());
            let Some(text) = text_opt else {
                return err_resp("400 Bad Request", "no active or candidate configuration");
            };
            let fleet = match crate::fleet::parse_kdl(&text) {
                Ok(f) => f,
                Err(e) => return err_resp("400 Bad Request", format!("configuration parse: {e}")),
            };
            const CALIBRATION_CHANNELS: [(&str, u32); 3] = [("2g", 1), ("5g", 36), ("6g", 1)];
            const CALIBRATION_TX_POWER_DBM: i32 = 20;
            let mut targets: Vec<(String, String, u32)> = Vec::new();
            for (ap_name, (fl, _)) in &placements {
                if fl != *floor {
                    continue;
                }
                let Some(ap) = fleet.aps.iter().find(|a| &a.name == ap_name) else { continue };
                for (band, ch) in CALIBRATION_CHANNELS {
                    let Some(profile_name) = radio_profile_for_band(&fleet, ap, band) else {
                        continue;
                    };
                    let Some(profile) = fleet.radio_profiles.get(&profile_name) else {
                        return err_resp(
                            "400 Bad Request",
                            format!("AP '{ap_name}' radio '{band}': missing radio-profile '{profile_name}'"),
                        );
                    };
                    let ov = match band {
                        "2g" => ap.radio_overrides_2g.as_ref(),
                        "5g" => ap.radio_overrides_5g.as_ref(),
                        "6g" => ap.radio_overrides_6g.as_ref(),
                        _ => None,
                    };
                    let htmode = ov.and_then(|o| o.htmode.clone())
                        .or_else(|| profile.htmode.clone())
                        .or_else(|| profile.channel_width.map(|w| format!("HE{w}")));
                    let country = ap_effective_country(&fleet, ap);
                    if let Err(e) = crate::rf::validate_channel_for_width(
                        band, htmode.as_deref(), country.as_deref(), ch,
                    ) {
                        return err_resp(
                            "400 Bad Request",
                            format!("AP '{ap_name}' radio '{band}': {e}"),
                        );
                    }
                    targets.push((ap_name.clone(), band.to_string(), ch));
                }
            }
            if targets.is_empty() {
                return err_resp("400 Bad Request", "no AP radios placed on this floor");
            }
            let previous = backend.candidate_text();
            let mut apply_result = Ok(());
            for (ap_name, band, ch) in &targets {
                let base = format!("ap.{ap_name}.radio.{band}");
                if let Err(e) = backend.set_path(
                    &format!("{base}.channel"),
                    &ch.to_string(),
                ) {
                    apply_result = Err(e);
                    break;
                }
                if let Err(e) = backend.set_path(
                    &format!("{base}.txpower"),
                    &CALIBRATION_TX_POWER_DBM.to_string(),
                ) {
                    apply_result = Err(e);
                    break;
                }
            }
            if apply_result.is_ok() {
                apply_result = backend.check_candidate();
            }
            if let Err(e) = apply_result {
                if let Some(prev) = previous {
                    let _ = backend.load_override(&prev);
                } else {
                    backend.discard();
                }
                return err_resp("400 Bad Request", e);
            }
            let changes: Vec<serde_json::Value> = targets
                .iter()
                .map(|(ap, band, ch)| serde_json::json!({
                    "ap": ap,
                    "band": band,
                    "channel": ch,
                    "txpower_dbm": CALIBRATION_TX_POWER_DBM,
                }))
                .collect();
            json_resp("200 OK", &serde_json::json!({
                "ok": true,
                "changes": changes,
                "diff": backend.compare_with(redact_diffs).unwrap_or_default(),
            }))
        }
        ("POST", ["floorplans", floor, "calibrate"]) => {
            let now = now_ms();
            if !crate::rf::load_floorplans(store, now).iter().any(|f| f.floor == *floor) {
                return err_resp("404 Not Found", "unknown floor");
            }
            let body_json: serde_json::Value = serde_json::from_slice(body).unwrap_or_default();
            let only_ap = body_json.get("ap").and_then(serde_json::Value::as_str);
            if let Some(ap) = only_ap {
                if !valid_name(ap) {
                    return err_resp("400 Bad Request", "invalid ap");
                }
                let placed = ap_placements_snapshot(store, now)
                    .get(ap)
                    .is_some_and(|(fl, _)| fl == *floor);
                if !placed {
                    return err_resp("400 Bad Request", "AP is not placed on this floor");
                }
            }
            let outcome = match crate::locate::calibrate_floor_bearings(
                store, floor, only_ap, now,
            ) {
                Ok(v) => v,
                Err(e) => return err_resp("400 Bad Request", e),
            };
            for update in &outcome.updated {
                let base = format!("ap.{}.bearing.{}", update.ap, update.band);
                for (prop, value) in [
                    ("antenna-spacing-mm", update.antenna_spacing_mm),
                    ("phase-offset-deg", update.phase_offset_deg),
                    ("bearing-offset-deg", update.bearing_offset_deg),
                ] {
                    if let Err(e) = backend.set_path(
                        &format!("{base}.{prop}"),
                        &format!("{value:.3}"),
                    ) {
                        return err_resp("400 Bad Request", e);
                    }
                }
            }
            json_resp("200 OK", &serde_json::to_value(&outcome).unwrap_or_default())
        }
        ("GET", ["floorplans"]) => {
            let floors = floor_map_backend(backend);
            json_resp("200 OK", &serde_json::json!({"floorplans": floors}))
        }
        ("POST", ["floorplans", "import", "apply"]) => {
            #[derive(Deserialize)]
            struct ApplyImport { model: ImportModel }
            let req: ApplyImport = match parse_json(body) { Ok(r) => r, Err(e) => return err_resp("400 Bad Request", e) };
            match backend.save_import_model(&req.model) {
                Ok(floors) => json_resp("200 OK", &serde_json::json!({"ok": true, "floors": floors})),
                Err(e) => err_resp("400 Bad Request", e),
            }
        }
        ("POST", ["floorplans", floor, "scale"]) => {
            #[derive(Deserialize)]
            struct ScalePoint { x: f64, y: f64 }
            #[derive(Deserialize)]
            struct ScaleReq { p1: ScalePoint, p2: ScalePoint, known_mm: f64 }
            if !valid_name(floor) { return err_resp("400 Bad Request", "invalid floor"); }
            let req: ScaleReq = match parse_json(body) { Ok(r) => r, Err(e) => return err_resp("400 Bad Request", e) };
            let dist = ((req.p2.x - req.p1.x).powi(2) + (req.p2.y - req.p1.y).powi(2)).sqrt();
            if !(dist > 1e-6 && req.known_mm.is_finite() && req.known_mm > 0.0) {
                return err_resp("400 Bad Request", "two distinct points and known_mm required");
            }
            // Manual calibration (manual_measure) scales geometry directly;
            // no calibration metadata is persisted in fleet.kdl.
            let factor = req.known_mm / dist;
            if !(0.05..=20.0).contains(&factor) {
                return err_resp("400 Bad Request", "scale correction factor out of range");
            }
            let mut fp = match find_floor_backend(backend, floor) { Ok(f) => f, Err(e) => return err_resp("404 Not Found", e) };
            fp.width_m *= factor; fp.height_m *= factor;
            for w in &mut fp.walls {
                w.start.x *= factor; w.start.y *= factor;
                w.end.x *= factor; w.end.y *= factor;
            }
            for a in &mut fp.ap_placements {
                a.x *= factor; a.y *= factor;
            }
            if let Err(e) = save_floor(backend, &fp) { return err_resp("400 Bad Request", e); }
            json_resp("200 OK", &serde_json::to_value(fp).unwrap_or_default())
        }
        ("GET", ["floorplans", floor, "background"]) => {
            if !valid_name(floor) { return err_resp("400 Bad Request", "invalid floor"); }
            match find_floor_backend(backend, floor) {
                Ok(fp) => {
                    let svg = fp.background.as_deref().and_then(floorplan_import::read_svg_background)
                        .or_else(|| fp.image_svg.clone());
                    match svg.as_deref().and_then(floorplan_import::svg_background) {
                        Some((ct, bytes)) => bytes_resp("200 OK", ct, &bytes),
                        None => err_resp("404 Not Found", "no floorplan background"),
                    }
                }
                Err(e) => err_resp("404 Not Found", e),
            }
        }
        ("GET", ["floorplans", floor]) => {
            if !valid_name(floor) { return err_resp("400 Bad Request", "invalid floor"); }
            match find_floor_backend(backend, floor) {
                Ok(fp) => json_resp("200 OK", &serde_json::to_value(fp).unwrap_or_default()),
                Err(e) => err_resp("404 Not Found", e),
            }
        }
        ("POST", ["floorplans", floor]) => {
            if !valid_name(floor) { return err_resp("400 Bad Request", "invalid floor"); }
            let patch: FloorplanPatch = match parse_json(body) {
                Ok(p) => p, Err(e) => return err_resp("400 Bad Request", e),
            };
            let mut fp = if let Ok(existing) = find_floor_backend(backend, floor) {
                existing
            } else {
                let Some(w) = patch.width_mm else { return err_resp("400 Bad Request", "width_mm required for new floorplan"); };
                let Some(h) = patch.height_mm else { return err_resp("400 Bad Request", "height_mm required for new floorplan"); };
                Floorplan {
                    floor: (*floor).to_string(),
                    site: patch.site.clone().unwrap_or_default(), holes: vec![],
                    name: patch.name.clone().unwrap_or_else(|| (*floor).to_string()),
                    width_m: w / 1000.0, height_m: h / 1000.0, image_svg: None, background: None,
                    walls: Vec::new(), ap_placements: Vec::new(), areas: Vec::new(),
                    default_wall_profile: patch.default_wall_profile.clone(),
                    default_wall_attenuation_db: patch.default_wall_attenuation_db.unwrap_or(6.0),
                    floor_attenuation_db: patch.floor_attenuation_db.unwrap_or(12.0),
                }
            };
            if let Err(e) = apply_patch(&mut fp, patch) { return err_resp("400 Bad Request", e); }
            if fp.site.is_empty() { fp.site = default_site_name(backend); }
            if let Err(e) = save_floor(backend, &fp) { return err_resp("400 Bad Request", e); }
            json_resp("200 OK", &serde_json::to_value(fp).unwrap_or_default())
        }
        ("POST", ["floorplans", floor, "import"]) => {
            if !valid_name(floor) { return err_resp("400 Bad Request", "invalid floor"); }
            let req: FloorplanImport = match parse_json(body) {
                Ok(r) => r, Err(e) => return err_resp("400 Bad Request", e),
            };
            let format = req.format.clone().unwrap_or_else(|| {
                if req.data_base64.is_some() { "auto".into() }
                else if req.data.as_deref().is_some_and(|d| d.contains("<svg")) { "svg".into() } else { "json".into() }
            });
            if req.data_base64.is_some() || matches!(format.as_str(), "pdf" | "dxf" | "dwg" | "ifc" | "raster" | "auto") {
                let mut payload = serde_json::to_value(&req).unwrap_or_default();
                if let Some(obj) = payload.as_object_mut() {
                    obj.insert("format".into(), serde_json::json!(format));
                    let opts = obj.entry("options".to_string()).or_insert_with(|| serde_json::json!({}));
                    if !opts.is_object() { *opts = serde_json::json!({}); }
                    if let Some(map) = opts.as_object_mut() {
                        map.insert("floor_id".into(), serde_json::json!(floor));
                        if let Some(name) = req.name.clone() { map.insert("name".into(), serde_json::json!(name)); }
                    }
                }
                match backend.import_floorplan(payload.to_string().as_bytes()).await {
                    Ok(v) => return json_resp("200 OK", &v),
                    Err(e) => return err_resp("400 Bad Request", e),
                }
            }
            let fp = find_floor_backend(backend, floor).ok();
            if format == "svg" {
                let data = req.data.as_deref().unwrap_or("");
                if data.len() > 3_000_000 { return err_resp("400 Bad Request", "SVG too large"); }
                let tr = match rf::trace_svg(
                    data,
                    req.scale_mm_per_unit.map(|v| v / 1000.0),
                    req.width_mm.map(|v| v / 1000.0),
                    req.height_mm.map(|v| v / 1000.0),
                ) {
                    Ok(t) => t, Err(e) => return err_resp("400 Bad Request", e),
                };
                let scale_source = tr.scale_source.clone();
                let scale_confidence = tr.scale_confidence;
                let warnings = tr.warnings.clone();
                let site = fp.as_ref().map(|f| f.site.clone()).filter(|s| !s.is_empty())
                    .unwrap_or_default();
                let safe_svg = match floorplan_import::sanitize_svg(data) { Ok(s) => s, Err(e) => return err_resp("400 Bad Request", e) };
                let background = match floorplan_import::save_svg_background(&safe_svg) { Ok(b) => b, Err(e) => return err_resp("400 Bad Request", e) };
                let mut new_fp = Floorplan {
                    floor: (*floor).to_string(), site,
                    holes: fp.as_ref().map(|f| f.holes.clone()).unwrap_or_default(),
                    name: req.name.clone().or_else(|| fp.as_ref().map(|f| f.name.clone())).unwrap_or_else(|| (*floor).to_string()),
                    width_m: tr.width_m, height_m: tr.height_m,
                    image_svg: Some(safe_svg),
                    background: Some(background),
                    walls: tr.walls,
                    ap_placements: fp.as_ref().map(|f| f.ap_placements.clone()).unwrap_or_default(),
                    areas: fp.as_ref().map(|f| f.areas.clone()).unwrap_or_default(),
                    default_wall_profile: req.default_wall_profile.clone().or_else(|| fp.as_ref().and_then(|f| f.default_wall_profile.clone())),
                    default_wall_attenuation_db: req.default_wall_attenuation_db.unwrap_or_else(|| fp.as_ref().map_or(6.0, |f| f.default_wall_attenuation_db)),
                    floor_attenuation_db: req.floor_attenuation_db.unwrap_or_else(|| fp.as_ref().map_or(12.0, |f| f.floor_attenuation_db)),
                };
                if let Some(existing) = fp.as_ref() {
                    new_fp.ap_placements.clone_from(&existing.ap_placements);
                }
                if new_fp.site.is_empty() { new_fp.site = default_site_name(backend); }
                if let Err(e) = save_floor(backend, &new_fp) { return err_resp("400 Bad Request", e); }
                return json_resp("200 OK", &serde_json::json!({
                    "floorplan": new_fp,
                    "warnings": warnings,
                    "scale_source": scale_source,
                    "scale_confidence": scale_confidence,
                }));
            }
            // JSON import: either full Floorplan in `data` or walls in request.
            let parsed: Option<Floorplan> = if let Some(data) = req.data.as_deref() {
                serde_json::from_str::<Floorplan>(data).ok()
            } else { None };
            let mut new_fp = if let Some(mut p) = parsed {
                p.floor = (*floor).to_string();
                p
            } else if let Some(walls) = req.walls {
                let mut p = fp.unwrap_or(Floorplan {
                    floor: (*floor).to_string(), site: String::new(), holes: vec![], name: req.name.clone().unwrap_or_else(|| (*floor).to_string()),
                    width_m: req.width_mm.unwrap_or(10_000.0) / 1000.0,
                    height_m: req.height_mm.unwrap_or(10_000.0) / 1000.0,
                    image_svg: None, background: None,
                    walls: Vec::new(), ap_placements: Vec::new(), areas: Vec::new(),
                    default_wall_profile: None, default_wall_attenuation_db: 6.0,
                    floor_attenuation_db: 12.0,
                });
                p.walls = walls;
                p
            } else {
                return err_resp("400 Bad Request", "import requires SVG data or JSON walls");
            };
            if let Some(svg) = new_fp.image_svg.clone() {
                match floorplan_import::sanitize_svg(&svg) {
                    Ok(s) => {
                        new_fp.background = Some(match floorplan_import::save_svg_background(&s) {
                            Ok(b) => b, Err(e) => return err_resp("400 Bad Request", e),
                        });
                        new_fp.image_svg = Some(s);
                    }
                    Err(e) => return err_resp("400 Bad Request", e),
                }
            }
            if let Some(n) = req.name { new_fp.name = n; }
            if let Some(v) = req.default_wall_profile { new_fp.default_wall_profile = Some(v); }
            if let Some(v) = req.default_wall_attenuation_db { new_fp.default_wall_attenuation_db = v; }
            if let Some(v) = req.floor_attenuation_db { new_fp.floor_attenuation_db = v; }
            if new_fp.site.is_empty() { new_fp.site = default_site_name(backend); }
            if let Err(e) = save_floor(backend, &new_fp) { return err_resp("400 Bad Request", e); }
            json_resp("200 OK", &serde_json::to_value(new_fp).unwrap_or_default())
        }
        ("POST", ["floorplans", floor, "walls"]) => {
            if !valid_name(floor) { return err_resp("400 Bad Request", "invalid floor"); }
            let mut wall: Wall = match parse_json(body) { Ok(w) => w, Err(e) => return err_resp("400 Bad Request", e) };
            let mut fp = match find_floor_backend(backend, floor) { Ok(f) => f, Err(e) => return err_resp("404 Not Found", e) };
            if wall.id.trim().is_empty() {
                wall.id = format!("w{}", fp.walls.iter().filter_map(|w| w.id.strip_prefix('w').and_then(|s| s.parse::<u32>().ok())).max().unwrap_or(0) + 1);
            }
            if let Some(existing) = fp.walls.iter_mut().find(|w| w.id == wall.id) {
                *existing = wall.clone();
            } else {
                fp.walls.push(wall.clone());
            }
            if let Err(e) = save_floor(backend, &fp) { return err_resp("400 Bad Request", e); }
            json_resp("200 OK", &serde_json::json!({"wall": wall, "floorplan": fp}))
        }
        ("POST" | "PUT", ["floorplans", floor, "walls", id]) => {
            if !valid_name(floor) || !valid_name(id) { return err_resp("400 Bad Request", "invalid id"); }
            let patch: serde_json::Value = match parse_json(body) { Ok(v) => v, Err(e) => return err_resp("400 Bad Request", e) };
            let mut fp = match find_floor_backend(backend, floor) { Ok(f) => f, Err(e) => return err_resp("404 Not Found", e) };
            let Some(wall) = fp.walls.iter_mut().find(|w| w.id == *id) else { return err_resp("404 Not Found", "wall not found"); };
            if let Some(profile) = patch.get("profile") {
                if profile.is_null() { wall.profile = None; } else if let Some(s) = profile.as_str() { wall.profile = Some(s.to_string()); }
            }
            if let Some(att) = patch.get("attenuation_db") {
                if att.is_null() { wall.attenuation_db = None; } else if let Some(v) = att.as_f64() { wall.attenuation_db = Some(v); }
            }
            let point_mm = |v: &serde_json::Value| -> Option<rf::Point2> {
                let x = v.get("x")?.as_f64()?;
                let y = v.get("y")?.as_f64()?;
                Some(rf::Point2 { x: x / 1000.0, y: y / 1000.0 })
            };
            if let Some(start) = patch.get("start").and_then(point_mm) { wall.start = start; }
            if let Some(end) = patch.get("end").and_then(point_mm) { wall.end = end; }
            if let Err(e) = save_floor(backend, &fp) { return err_resp("400 Bad Request", e); }
            json_resp("200 OK", &serde_json::to_value(fp).unwrap_or_default())
        }
        ("DELETE", ["floorplans", floor, "walls", id]) => {
            if !valid_name(floor) || !valid_name(id) { return err_resp("400 Bad Request", "invalid id"); }
            let mut fp = match find_floor_backend(backend, floor) { Ok(f) => f, Err(e) => return err_resp("404 Not Found", e) };
            let before = fp.walls.len();
            fp.walls.retain(|w| w.id != *id);
            if fp.walls.len() == before { return err_resp("404 Not Found", "wall not found"); }
            if let Err(e) = save_floor(backend, &fp) { return err_resp("400 Bad Request", e); }
            json_resp("200 OK", &serde_json::to_value(fp).unwrap_or_default())
        }
        ("POST", ["floorplans", floor, "aps", ap, "move"]) => {
            #[derive(Deserialize)]
            struct MoveAp { to_floor: String, #[serde(default)] x: Option<f64>, #[serde(default)] y: Option<f64> }
            if !valid_name(floor) || !valid_name(ap) { return err_resp("400 Bad Request", "invalid id"); }
            let req: MoveAp = match parse_json(body) { Ok(r) => r, Err(e) => return err_resp("400 Bad Request", e) };
            let mut src = match find_floor_backend(backend, floor) { Ok(f) => f, Err(e) => return err_resp("404 Not Found", e) };
            let Some(pos) = src.ap_placements.iter().position(|p| p.ap == *ap) else {
                return err_resp("404 Not Found", "AP not placed on this floor");
            };
            let mut placement = src.ap_placements.remove(pos);
            if let Some(x) = req.x { placement.x = x / 1000.0; }
            if let Some(y) = req.y { placement.y = y / 1000.0; }
            if req.to_floor.trim().is_empty() || req.to_floor == "inventory" {
                if let Err(e) = save_floor(backend, &src) { return err_resp("400 Bad Request", e); }
                if let Err(e) = sync_ap_placement_to_config(backend, ap, None, None) { return err_resp("400 Bad Request", e); }
                return json_resp("200 OK", &serde_json::json!({"moved_to": serde_json::Value::Null, "placement": placement}));
            }
            if !valid_name(&req.to_floor) { return err_resp("400 Bad Request", "invalid floor"); }
            if req.to_floor.as_str() == *floor {
                src.ap_placements.push(placement.clone());
                if let Err(e) = save_floor(backend, &src) { return err_resp("400 Bad Request", e); }
                if let Err(e) = sync_ap_placement_to_config(backend, ap, Some(floor), Some(&placement)) { return err_resp("400 Bad Request", e); }
                return json_resp("200 OK", &serde_json::json!({"moved_to": floor, "placement": placement}));
            }
            let mut dst = match find_floor_backend(backend, &req.to_floor) { Ok(f) => f, Err(e) => return err_resp("404 Not Found", e) };
            dst.ap_placements.retain(|p| p.ap != *ap);
            dst.ap_placements.push(placement.clone());
            if let Err(e) = save_floor(backend, &dst) { return err_resp("400 Bad Request", e); }
            if let Err(e) = save_floor(backend, &src) { return err_resp("400 Bad Request", e); }
            if let Err(e) = sync_ap_placement_to_config(backend, ap, Some(&req.to_floor), Some(&placement)) { return err_resp("400 Bad Request", e); }
            json_resp("200 OK", &serde_json::json!({"moved_to": req.to_floor, "placement": placement}))
        }
        ("POST", ["floorplans", floor, "aps", ap]) => {
            if !valid_name(floor) || !valid_name(ap) { return err_resp("400 Bad Request", "invalid id"); }
            let mut placement: ApPlacement = match parse_json(body) { Ok(p) => p, Err(e) => return err_resp("400 Bad Request", e) };
            placement.ap = (*ap).to_string();
            let mut fp = match find_floor_backend(backend, floor) { Ok(f) => f, Err(e) => return err_resp("404 Not Found", e) };
            if let Some(existing) = fp.ap_placements.iter_mut().find(|p| p.ap == *ap) {
                *existing = placement.clone();
            } else {
                fp.ap_placements.push(placement.clone());
            }
            if let Err(e) = save_floor(backend, &fp) { return err_resp("400 Bad Request", e); }
            // An AP can only live on one floor; placing it here moves it off
            // any other floorplan.
            for mut other in floor_map_backend(backend) {
                if other.floor.as_str() == *floor { continue; }
                let before = other.ap_placements.len();
                other.ap_placements.retain(|p| p.ap != *ap);
                if other.ap_placements.len() != before {
                    if let Err(e) = save_floor(backend, &other) { return err_resp("400 Bad Request", e); }
                }
            }
            if let Err(e) = sync_ap_placement_to_config(backend, ap, Some(floor), Some(&placement)) { return err_resp("400 Bad Request", e); }
            json_resp("200 OK", &serde_json::json!({"placement": placement, "floorplan": fp}))
        }
        ("DELETE", ["floorplans", floor, "aps", ap]) => {
            if !valid_name(floor) || !valid_name(ap) { return err_resp("400 Bad Request", "invalid id"); }
            let mut fp = match find_floor_backend(backend, floor) { Ok(f) => f, Err(e) => return err_resp("404 Not Found", e) };
            fp.ap_placements.retain(|p| p.ap != *ap);
            if let Err(e) = save_floor(backend, &fp) { return err_resp("400 Bad Request", e); }
            if let Err(e) = sync_ap_placement_to_config(backend, ap, None, None) { return err_resp("400 Bad Request", e); }
            json_resp("200 OK", &serde_json::to_value(fp).unwrap_or_default())
        }
        ("GET", ["rf", "aps"]) => {
            let floors = floor_map_backend(backend);
            let fleet = current_fleet(backend);
            let aps = gather_ap_inputs(store, &floors, fleet.as_ref());
            let fleet_aps: Vec<serde_json::Value> = crate::users::build_aps(store, now_ms())
                .into_iter()
                .map(|a| {
                    let area = fleet.as_ref().and_then(|f| {
                        f.aps.iter().find(|x| x.name == a.name).and_then(|x| x.area.clone())
                    });
                    serde_json::json!({"name": a.name, "model": a.model, "endpoint": a.endpoint, "area": area})
                })
                .collect();
            let planned_aps: Vec<PlannedAp> = planned_ap_map(store).into_values().collect();
            let mut groups: Vec<String> = fleet.as_ref().map(|f| f.groups.keys().cloned().collect()).unwrap_or_default();
            groups.sort();
            let mut area_aps: std::collections::HashMap<&String, Vec<&str>> = std::collections::HashMap::new();
            if let Some(f) = fleet.as_ref() {
                for a in &f.aps {
                    if let Some(area) = &a.area {
                        area_aps.entry(area).or_default().push(&a.name);
                    }
                }
            }
            let mut areas: Vec<serde_json::Value> = fleet
                .as_ref()
                .map(|f| {
                    let mut names: Vec<&String> = f.areas.keys().collect();
                    names.sort();
                    names
                        .into_iter()
                        .map(|name| {
                            serde_json::json!({
                                "name": name,
                                "description": f.areas[name].description,
                                "aps": area_aps.get(name).cloned().unwrap_or_default(),
                            })
                        })
                        .collect()
                })
                .unwrap_or_default();
            areas.sort_by(|a, b| {
                a.get("name").and_then(|v| v.as_str()).unwrap_or("").cmp(b.get("name").and_then(|v| v.as_str()).unwrap_or(""))
            });
            json_resp("200 OK", &serde_json::json!({"aps": aps, "fleet_aps": fleet_aps, "planned_aps": planned_aps, "groups": groups, "areas": areas}))
        }
        ("GET", ["mdns", "inventory"]) => {
            // Passive mDNS inventory with per-area device whitelist status.
            // Enriched on the UI path so the view can show, for each observed
            // device, whether it is approved (whitelisted) and in which
            // lookup-areas — the raw /v1/state/mdns stays policy-free.
            let fleet = current_fleet(backend);
            let at = now_ms();
            let mut devices = crate::mdns::snapshot_json(store, at);
            if let Some(list) = devices.get_mut("devices").and_then(|d| d.as_array_mut()) {
                let fleet_ref = fleet.as_ref();
                for d in list.iter_mut() {
                    let mac = d.get("mac").and_then(|m| m.as_str()).unwrap_or("");
                    let vlan = d.get("vlan").and_then(serde_json::Value::as_u64);
                    let entry = fleet_ref.and_then(|f| {
                        // Entries are isolated per (MAC, VLAN): match the
                        // entry bound to this row's VLAN exactly; a legacy
                        // entry with no vlan is unrestricted and matches
                        // every row.
                        let row_vlan = vlan.and_then(|v| u16::try_from(v).ok());
                        f.mdns_devices.values()
                            .find(|x| x.mac.eq_ignore_ascii_case(mac) && x.vlan == row_vlan)
                            .or_else(|| f.mdns_devices.values()
                                .find(|x| x.mac.eq_ignore_ascii_case(mac) && x.vlan.is_none()))
                    });
                    let (approved, lookup_areas, allowed_services) = match entry {
                        Some(e) => (true, e.lookup_areas.clone(), Some(e.services.clone())),
                        None => (false, Vec::new(), None),
                    };
                    let area = d.get("area").and_then(|a| a.as_str()).map(String::from);
                    let in_policy_area = match (fleet_ref, area.as_deref()) {
                        (Some(f), Some(a)) => f.areas.contains_key(a),
                        _ => false,
                    };
                    // The VLAN this device was seen on, plus every VLAN whose
                    // routed subnet or controller-port maps to a declared
                    // area — used to flag scope creep in the UI.
                    let mut vlans_seen = vec![vlan];
                    if let Some(f) = fleet_ref {
                        for v in f.vlans.values() {
                            if v.routed_interface.is_some() && area.as_deref().is_some_and(|a| f.areas.contains_key(a)) {
                                vlans_seen.push(Some(u64::from(v.vlan_id)));
                            }
                        }
                    }
                    d["vlans"] = serde_json::json!(vlans_seen);
                    d["approved"] = serde_json::json!(approved);
                    d["lookup_areas"] = serde_json::json!(lookup_areas);
                    d["services_allowed"] = serde_json::json!(allowed_services);
                    d["area_known"] = serde_json::json!(in_policy_area);
                    if let Some(a) = &area { d["area"] = serde_json::json!(a); }
                }
                // Area filter: ?area=<name> keeps only devices observed in
                // that area (or approved for it as a lookup area).
                if let Some(want) = query_param(query, "area").filter(|w| !w.is_empty()) {
                    list.retain(|d| {
                        let dev_area = d.get("area").and_then(|a| a.as_str()).unwrap_or("");
                        let lookup = d.get("lookup_areas").and_then(|l| l.as_array());
                        dev_area == want
                            || lookup.is_some_and(|l| l.iter().any(|v| v.as_str() == Some(want.as_str())))
                    });
                }
                // Service filter: ?service=_ipp._tcp
                if let Some(want) = query_param(query, "service").filter(|w| !w.is_empty()) {
                    list.retain(|d| {
                        d.get("services").and_then(|s| s.as_array())
                            .is_some_and(|svcs| svcs.iter().any(|s| s.get("service").and_then(|x| x.as_str()) == Some(want.as_str())))
                    });
                }
            }
            json_resp("200 OK", &devices)
        }
        ("GET", ["areas"]) => {
            let fleet = current_fleet(backend);
            let mut areas: Vec<serde_json::Value> = fleet
                .as_ref()
                .map(|f| {
                    let mut names: Vec<&String> = f.areas.keys().collect();
                    names.sort();
                    names
                        .into_iter()
                        .map(|name| {
                            let aps: Vec<&str> = f
                                .aps
                                .iter()
                                .filter(|a| a.area.as_deref() == Some(name.as_str()))
                                .map(|a| a.name.as_str())
                                .collect();
                            serde_json::json!({"name": name, "description": f.areas[name].description, "aps": aps})
                        })
                        .collect()
                })
                .unwrap_or_default();
            areas.sort_by(|a, b| {
                a.get("name").and_then(|v| v.as_str()).unwrap_or("").cmp(b.get("name").and_then(|v| v.as_str()).unwrap_or(""))
            });
            json_resp("200 OK", &serde_json::json!({"areas": areas}))
        }
        ("POST", ["areas", name]) => {
            if !valid_name(name) || name.chars().any(|c| !c.is_ascii_alphanumeric() && c != '-' && c != '_') {
                return err_resp("400 Bad Request", "invalid area name (alphanumeric, '-', '_')");
            }
            let desc: Option<String> = if body.is_empty() || body == b"{}" {
                None
            } else {
                match parse_json::<serde_json::Value>(body) {
                    Ok(v) => v.get("description").and_then(|d| d.as_str()).map(String::from),
                    Err(e) => return err_resp("400 Bad Request", e),
                }
            };
            let outcome = if desc.as_deref().is_some_and(|d| !d.trim().is_empty()) {
                backend.set_path(&format!("area.{name}.description"), desc.as_deref().unwrap_or(""))
            } else {
                backend.set_path(&format!("area.{name}"), "")
            };
            if let Err(e) = outcome {
                return err_resp("400 Bad Request", e);
            }
            json_resp("200 OK", &serde_json::json!({"ok": true, "area": name}))
        }
        ("DELETE", ["areas", name]) => {
            let Some(fleet) = current_fleet(backend) else { return err_resp("400 Bad Request", "no active fleet configuration") };
            if !fleet.areas.contains_key(*name) {
                return err_resp("404 Not Found", format!("unknown area '{name}'"));
            }
            // Strip the area from every AP that references it first; a
            // dangling reference would fail candidate validation.
            for ap in &fleet.aps {
                if ap.area.as_deref() == Some(name) {
                    let _ = backend.delete_path(&format!("ap.{}.area", ap.name));
                }
            }
            let _ = backend.delete_path(&format!("area.{name}"));
            json_resp("200 OK", &serde_json::json!({"ok": true}))
        }
        ("POST", ["aps", ap, "area"]) => {
            let v: serde_json::Value = match parse_json(body) {
                Ok(v) => v,
                Err(e) => return err_resp("400 Bad Request", e),
            };
            let area = v.get("area").and_then(|a| a.as_str()).unwrap_or("");
            if let Some(f) = current_fleet(backend) {
                if !area.is_empty() && !f.areas.contains_key(area) {
                    return err_resp("400 Bad Request", format!("unknown area '{area}' (create it first)"));
                }
                if !f.aps.iter().any(|a| a.name == *ap) {
                    return err_resp("404 Not Found", format!("AP '{ap}' not in fleet"));
                }
            }
            let outcome = if area.is_empty() {
                backend.delete_path(&format!("ap.{ap}.area"))
            } else {
                backend.set_path(&format!("ap.{ap}.area"), area)
            };
            if let Err(e) = outcome {
                return err_resp("400 Bad Request", e);
            }
            json_resp("200 OK", &serde_json::json!({"ok": true, "ap": ap, "area": area}))
        }
        // --- Floorplan area polygons: drawing geometry + config-backed bulk
        // assignment. The polygon lives in floorplan state (like walls); the
        // assignment it stages is the normal `ap.<name>.area` config path.
        ("POST", ["floorplans", floor, "areas"]) => {
            if !valid_name(floor) { return err_resp("400 Bad Request", "invalid floor"); }
            let v: serde_json::Value = match parse_json(body) {
                Ok(v) => v,
                Err(e) => return err_resp("400 Bad Request", e),
            };
            let area = v.get("area").and_then(|a| a.as_str()).unwrap_or("").trim().to_string();
            if area.is_empty() {
                return err_resp("400 Bad Request", "area required");
            }
            let points: Vec<rf::Point2> = match v.get("points").and_then(|p| p.as_array()) {
                Some(arr) => {
                    let mut pts = Vec::with_capacity(arr.len());
                    for p in arr {
                        let (Some(x), Some(y)) = (p.get(0).and_then(serde_json::Value::as_f64), p.get(1).and_then(serde_json::Value::as_f64)) else {
                            return err_resp("400 Bad Request", "each point must be [x,y]");
                        };
                        pts.push(rf::Point2 { x: x / 1000.0, y: y / 1000.0 });
                    }
                    pts
                }
                None => return err_resp("400 Bad Request", "points array required"),
            };
            if let Some(f) = current_fleet(backend) {
                if !f.areas.contains_key(&area) {
                    return err_resp("400 Bad Request", format!("unknown area '{area}' (create it first)"));
                }
            }
            let mut fp = match find_floor_backend(backend, floor) {
                Ok(fp) => fp,
                Err(e) => return err_resp("404 Not Found", &e),
            };
            upsert_area_polygon(&mut fp, &area, points);
            if let Err(e) = save_floor(backend, &fp) { return err_resp("400 Bad Request", e); }
            json_resp("200 OK", &serde_json::to_value(fp).unwrap_or_default())
        }
        ("DELETE", ["floorplans", floor, "areas", name]) => {
            if !valid_name(floor) || !valid_name(name) {
                return err_resp("400 Bad Request", "invalid floor or area");
            }
            let mut fp = match find_floor_backend(backend, floor) {
                Ok(fp) => fp,
                Err(e) => return err_resp("404 Not Found", &e),
            };
            let before = fp.areas.len();
            fp.areas.retain(|a| a.area != *name);
            if fp.areas.len() == before {
                return err_resp("404 Not Found", format!("no boundary drawn for area '{name}'"));
            }
            if let Err(e) = save_floor(backend, &fp) { return err_resp("400 Bad Request", e); }
            json_resp("200 OK", &serde_json::json!({"ok": true, "area": name}))
        }
        ("POST", ["floorplans", floor, "areas", name, "assign"]) => {
            if !valid_name(floor) || !valid_name(name) {
                return err_resp("400 Bad Request", "invalid floor or area");
            }
            let Some(fleet) = current_fleet(backend) else { return err_resp("400 Bad Request", "no active fleet configuration") };
            if !fleet.areas.contains_key(*name) {
                return err_resp("400 Bad Request", format!("unknown area '{name}'"));
            }
            let fp = match find_floor_backend(backend, floor) {
                Ok(fp) => fp,
                Err(e) => return err_resp("404 Not Found", &e),
            };
            let inside = aps_in_area_polygon(&fp, name);
            let mut assigned: Vec<String> = Vec::new();
            let mut unknown: Vec<String> = Vec::new();
            for ap in &inside {
                if !fleet.aps.iter().any(|a| &a.name == ap) {
                    unknown.push(ap.clone());
                    continue;
                }
                if let Err(e) = backend.set_path(&format!("ap.{ap}.area"), name) {
                    return err_resp("400 Bad Request", e);
                }
                assigned.push(ap.clone());
            }
            json_resp("200 OK", &serde_json::json!({
                "ok": true, "area": name, "floor": floor,
                "inside": inside, "assigned": assigned,
                "not_in_fleet": unknown,
            }))
        }
        ("GET", ["planned-aps"]) => {
            let mut planned_aps: Vec<PlannedAp> = planned_ap_map(store).into_values().collect();
            planned_aps.sort_by(|a, b| a.name.cmp(&b.name));
            json_resp("200 OK", &serde_json::json!({"planned_aps": planned_aps}))
        }
        ("POST", ["planned-aps"]) => {
            let mut pa: PlannedAp = match parse_json(body) { Ok(p) => p, Err(e) => return err_resp("400 Bad Request", e) };
            pa.name = pa.name.trim().to_string();
            if !valid_name(&pa.name) { return err_resp("400 Bad Request", "invalid planned AP name"); }
            if let Err(e) = rf::validate_planned_ap(&pa) { return err_resp("400 Bad Request", e); }
            if crate::users::build_aps(store, now_ms()).iter().any(|a| a.name == pa.name) {
                return err_resp("400 Bad Request", format!("AP '{}' already exists in fleet", pa.name));
            }
            let fleet = current_fleet(backend);
            if let Some(f) = fleet.as_ref() {
                for g in &pa.groups {
                    if !f.groups.contains_key(g) {
                        return err_resp("400 Bad Request", format!("planned AP '{}': unknown ap-group '{}'", pa.name, g));
                    }
                }
            } else {
                return err_resp("400 Bad Request", "no active fleet configuration to resolve ap-groups");
            }
            let v = match serde_json::to_value(&pa) { Ok(v) => v, Err(e) => return err_resp("400 Bad Request", e.to_string()) };
            backend.set_state(format!("planned_ap:{}", pa.name), "config", v, None);
            json_resp("200 OK", &serde_json::json!({"planned_ap": pa}))
        }
        ("DELETE", ["planned-aps", name]) => {
            if !valid_name(name) { return err_resp("400 Bad Request", "invalid planned AP name"); }
            for mut fp in floor_map_backend(backend) {
                let before = fp.ap_placements.len();
                fp.ap_placements.retain(|p| p.ap != *name);
                if fp.ap_placements.len() != before {
                    if let Err(e) = save_floor(backend, &fp) { return err_resp("400 Bad Request", e); }
                }
            }
            backend.clear_state(format!("planned_ap:{name}"), "config");
            json_resp("200 OK", &serde_json::json!({"deleted": name}))
        }
        ("POST", ["planned-aps", name, "assign"]) => {
            #[derive(Deserialize)]
            struct AssignReq { to: String }
            if !valid_name(name) { return err_resp("400 Bad Request", "invalid planned AP name"); }
            let req: AssignReq = match parse_json(body) { Ok(r) => r, Err(e) => return err_resp("400 Bad Request", e) };
            let to = req.to.trim().to_string();
            if !valid_name(&to) { return err_resp("400 Bad Request", "invalid target AP name"); }
            if !planned_ap_map(store).contains_key(*name) {
                return err_resp("404 Not Found", format!("planned AP '{name}' not found"));
            }
            if !crate::users::build_aps(store, now_ms()).iter().any(|a| a.name == to) {
                return err_resp("400 Bad Request", format!("AP '{to}' is not provisioned in the fleet"));
            }
            let mut moved = 0usize;
            let mut assigned_floor: Option<String> = None;
            let mut assigned_placement: Option<ApPlacement> = None;
            for mut fp in floor_map_backend(backend) {
                let mut changed = false;
                if fp.ap_placements.iter().any(|p| p.ap == to) {
                    fp.ap_placements.retain(|p| p.ap != to);
                    changed = true;
                }
                for p in &mut fp.ap_placements {
                    if p.ap == *name {
                        p.ap.clone_from(&to);
                        moved += 1;
                        changed = true;
                        assigned_floor = Some(fp.floor.clone());
                        assigned_placement = Some(p.clone());
                    }
                }
                if changed {
                    if let Err(e) = save_floor(backend, &fp) { return err_resp("400 Bad Request", e); }
                }
            }
            if let Some(p) = &assigned_placement {
                if let Err(e) = sync_ap_placement_to_config(backend, &to, assigned_floor.as_deref(), Some(p)) {
                    return err_resp("400 Bad Request", e);
                }
            }
            backend.clear_state(format!("planned_ap:{name}"), "config");
            json_resp("200 OK", &serde_json::json!({"assigned": moved, "to": to}))
        }
        ("POST", ["rf", "simulate"]) => {
            #[derive(Deserialize)]
            struct SimReq { floor: String, band: String, #[serde(default)] step_m: Option<f64>, #[serde(default)] threshold_dbm: Option<f64>, #[serde(default)] ap: Option<String> }
            let req: SimReq = match parse_json(body) { Ok(r) => r, Err(e) => return err_resp("400 Bad Request", e) };
            let floors = floor_map_backend(backend);
            let profiles = profile_map(store);
            let mats = material_map(store);
            let fleet = current_fleet(backend);
            let aps = gather_ap_inputs(store, &floors, fleet.as_ref());
            match rf::simulate_with_filter(&req.floor, &req.band, req.step_m.unwrap_or(2.0), &floors, &profiles, &mats, &aps, req.threshold_dbm.unwrap_or(-67.0), req.ap.as_deref()) {
                Ok(sim) => json_resp("200 OK", &serde_json::to_value(sim).unwrap_or_default()),
                Err(e) => err_resp("400 Bad Request", e),
            }
        }
        ("POST", ["rf", "wave"]) => {
            #[derive(Deserialize)]
            struct WaveReq { floor: String, band: String, #[serde(default)] step_m: Option<f64>, #[serde(default)] ap: Option<String> }
            let req: WaveReq = match parse_json(body) { Ok(r) => r, Err(e) => return err_resp("400 Bad Request", e) };
            let floors = floor_map_backend(backend);
            let profiles = profile_map(store);
            let mats = material_map(store);
            let fleet = current_fleet(backend);
            let aps = gather_ap_inputs(store, &floors, fleet.as_ref());
            match rf::build_wave_grid(&req.floor, &req.band, req.step_m.unwrap_or(1.0), &floors, &profiles, &mats, &aps, req.ap.as_deref()) {
                Ok(w) => json_resp("200 OK", &serde_json::to_value(w).unwrap_or_default()),
                Err(e) => err_resp("400 Bad Request", e),
            }
        }
        ("GET", ["rf", "channel-history"]) => {
            let days = query_param(query, "days").and_then(|v| v.parse::<u32>().ok()).unwrap_or(7).clamp(1, 30);
            match crate::telemetry::rf_channel_observations(days).await {
                Ok(channels) => json_resp("200 OK", &serde_json::json!({
                    "days": days,
                    "telemetry_available": crate::telemetry::clickhouse_url().is_some(),
                    "channels": channels,
                })),
                Err(e) => err_resp("400 Bad Request", e),
            }
        }
        ("POST", ["rf", "plan"]) => {
            #[derive(Deserialize)]
            struct PlanReq {
                #[serde(default)] step_m: Option<f64>,
                #[serde(default)] threshold_dbm: Option<f64>,
                #[serde(default)] allowed_channels: Option<HashMap<String, Vec<u32>>>,
                #[serde(default)] history_days: Option<u32>,
            }
            let req: PlanReq = if body.is_empty() { PlanReq { step_m: None, threshold_dbm: None, allowed_channels: None, history_days: None } } else { match parse_json(body) { Ok(r) => r, Err(e) => return err_resp("400 Bad Request", e) } };
            let floors = floor_map_backend(backend);
            let profiles = profile_map(store);
            let mats = material_map(store);
            let fleet = current_fleet(backend);
            let aps = gather_ap_inputs(store, &floors, fleet.as_ref());
            let history_days = req.history_days.unwrap_or(7).clamp(1, 30);
            let observations = crate::telemetry::rf_channel_observations(history_days).await.unwrap_or_default();
            match rf::plan_channels_and_power_with_override(
                &floors, &profiles, &mats, &aps,
                req.step_m.unwrap_or(2.0), req.threshold_dbm.unwrap_or(-67.0),
                req.allowed_channels.as_ref(), &observations, history_days,
            ) {
                Ok(plan) => json_resp("200 OK", &serde_json::to_value(plan).unwrap_or_default()),
                Err(e) => err_resp("400 Bad Request", e),
            }
        }
        ("POST", ["rf", "apply"]) => {
            #[derive(Deserialize)]
            struct ApplyReq { plan: rf::RfPlan, #[serde(default)] approve: bool }
            let req: ApplyReq = match parse_json(body) { Ok(r) => r, Err(e) => return err_resp("400 Bad Request", e) };
            if !req.approve { return err_resp("400 Bad Request", "explicit approve=true required"); }
            match apply_plan_to_candidate(backend, &req.plan, redact_diffs).await {
                Ok(v) => json_resp("200 OK", &v),
                Err(e) => err_resp("400 Bad Request", e),
            }
        }
        ("GET", ["config", "diff"]) => match backend.compare_with(redact_diffs) {
            Ok(diff) => json_resp("200 OK", &serde_json::json!({"diff": diff})),
            Err(e) => err_resp("400 Bad Request", e),
        },
        // Staged candidate edits for UI flows (whitelist rows, area pickers):
        // same paths the CLI uses, resolved against the candidate.
        ("POST", ["config", "set"]) => {
            #[derive(Deserialize)]
            struct SetPathReq { path: String, #[serde(default)] value: String }
            let req: SetPathReq = match parse_json(body) { Ok(r) => r, Err(e) => return err_resp("400 Bad Request", e) };
            match backend.set_path(&req.path, &req.value) {
                Ok(()) => json_resp("200 OK", &serde_json::json!({"ok": true})),
                Err(e) => err_resp("400 Bad Request", e),
            }
        }
        ("POST", ["config", "delete"]) => {
            #[derive(Deserialize)]
            struct DeletePathReq { path: String }
            let req: DeletePathReq = match parse_json(body) { Ok(r) => r, Err(e) => return err_resp("400 Bad Request", e) };
            match backend.delete_path(&req.path) {
                Ok(()) => json_resp("200 OK", &serde_json::json!({"ok": true})),
                Err(e) => err_resp("400 Bad Request", e),
            }
        }
        ("POST", ["config", "discard"]) => {
            backend.discard();
            json_resp("200 OK", &serde_json::json!({"status": "discarded"}))
        },
        ("POST", ["config", "commit"]) => {
            #[derive(Deserialize)]
            struct CommitReq { #[serde(default)] confirm: bool, #[serde(default)] comment: Option<String>, #[serde(default)] actor: Option<String> }
            let req: CommitReq = match parse_json(body) { Ok(r) => r, Err(e) => return err_resp("400 Bad Request", e) };
            if !req.confirm { return err_resp("400 Bad Request", "explicit confirm=true required after reviewing pending changes"); }
            match backend.commit(req.actor.as_deref().unwrap_or("ui"), req.comment.as_deref()) {
                Ok(()) => json_resp("200 OK", &serde_json::json!({"status": "committed"})),
                Err(e) => err_resp("400 Bad Request", e),
            }
        }
        _ => err_resp("404 Not Found", "unknown ui route"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{ConfigManager, GitConfig, GitMode};
    use std::sync::Arc;

    const CFG: &str = r#"site "lab" {
}
radio-profiles {
    radio-profile "rp5" {
        htmode "HE80"
        txpower 20
        channel 36
        channel-width 80
        ofdma enable
        mu-mimo enable
        airtime-fairness enable
        beacon-interval 100
        dtim-period 5
    }
}
ssid-profiles {
    ssid-profile "p" {
        ssid "s"
        encryption "psk2"
        key "k"
    }
}
ap-groups {
    ap-group "g" {
        country "NL"
        radio "2g" {
            ssid "p"
            radio-profile "rp5"
        }
        radio "5g" {
            ssid "p"
            radio-profile "rp5"
        }
    }
}
ap "ap1" {
    ap-group "g"
    floor "1"
    position "2000,5000"
    height 3000
    facing 90
}
"#;

    fn manager(tag: &str) -> (Arc<ConfigManager>, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!("wavetail-ui-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let store = Arc::new(StateStore::new("controller0"));
        let mgr = Arc::new(ConfigManager::new(store, dir.join("fleet.kdl"), GitConfig {
            dir: Some(dir.join("git")), mode: GitMode::Local, remote: None, branch: "main".into(), push: false, poll_s: 60,
        }));
        std::fs::write(&mgr.fleet_path, CFG).unwrap();
        mgr.startup().unwrap();
        (mgr, dir)
    }

    fn json(resp: &[u8]) -> serde_json::Value {
        let split = resp.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        serde_json::from_slice(&resp[split + 4..]).unwrap()
    }

    #[tokio::test]
    async fn viewer_config_diff_redacts_secrets_for_normalized_paths() {
        let (mgr, _dir) = manager("redactdiff");
        let store = Arc::new(StateStore::new("controller0"));
        mgr.configure().unwrap();
        let changed = CFG
            .replace("ssid \"s\"", "ssid \"new\"")
            .replace("key \"k\"", "key \"new-secret\"");
        mgr.load_override(&changed).unwrap();
        let backend = UiBackend::Local { store: &store, config: &mgr };
        let resp = route_ui_for_role(&backend, "GET", "/v1/ui/config/%64iff/", b"", true).await;
        let v = json(&resp);
        let diff = v["diff"].as_str().unwrap_or("");
        assert!(!diff.contains("new-secret"), "{diff}");
        assert!(diff.contains("ssid \"new\""), "{diff}");
        assert!(diff.contains("key \"***\""), "{diff}");
        let resp = route_ui(&backend, "GET", "/v1/ui/config/diff", b"").await;
        let v = json(&resp);
        let diff = v["diff"].as_str().unwrap_or("");
        assert!(diff.contains("new-secret"), "admin diff must stay unredacted: {diff}");
    }

    #[tokio::test]
    async fn sta_history_route_serves_200_with_station_list() {
        let (mgr, _dir) = manager("stahist");
        let store = Arc::new(StateStore::new("controller0"));
        // Still-connected client: its name enriches the history rows.
        store.set_local(
            StateKey::UserField { client: "02:00:00:00:00:09".into(), field: "identity".into() },
            serde_json::json!({"radius_user": "carol", "outer_identity": "anon@example.org"}),
            None,
        );
        let resp = route_ui(&UiBackend::Local { store: &store, config: &mgr }, "GET", "/v1/ui/sta-history?range=86400", b"").await;
        assert!(String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 200 OK"));
        let v = json(&resp);
        assert!(v["stations"].is_array());
        assert_eq!(v["range_s"], 86_400);
        // The q filter must be accepted and passed through to the query.
        let resp = route_ui(&UiBackend::Local { store: &store, config: &mgr }, "GET", "/v1/ui/sta-history?range=86400&q=02%3A00", b"").await;
        assert!(String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 200 OK"));
    }

    #[tokio::test]
    async fn sta_blacklist_kick_and_reauth_routes_update_state() {
        let (mgr, _dir) = manager("blacklist-ui");
        let store = mgr.store.clone();
        let backend = UiBackend::Local { store: &store, config: &mgr };
        let mac = "02:00:00:00:00:71";
        // Seed an active client row; blacklisting must remove it immediately.
        for (field, value) in [
            ("ap", serde_json::json!("ap1")),
            ("ipv4", serde_json::json!("10.0.0.71")),
            ("last_seen", serde_json::json!(crate::now_ms())),
        ] {
            store.set_local(
                StateKey::UserField { client: mac.into(), field: field.into() },
                value,
                None,
            );
        }
        assert!(crate::users::build_users(&store, crate::now_ms()).iter().any(|u| u.mac == mac));
        let r = route_ui(&backend, "POST", &format!("/v1/ui/sta/{mac}/blacklist"), br#"{"reason":"lost"}"#).await;
        assert!(String::from_utf8_lossy(&r).starts_with("HTTP/1.1 200"), "{}", String::from_utf8_lossy(&r));
        assert!(mgr.active_text().unwrap().contains("02:00:00:00:00:71"), "{}", mgr.active_text().unwrap());
        assert!(crate::users::build_users(&store, crate::now_ms()).iter().all(|u| u.mac != mac));
        let list = json(&route_ui(&backend, "GET", "/v1/ui/blacklist", b"").await);
        assert_eq!(list["entries"][0]["mac"], mac);
        assert_eq!(list["entries"][0]["reason"], "lost");
        let sta = json(&route_ui(&backend, "GET", &format!("/v1/ui/sta/{mac}"), b"").await);
        assert_eq!(sta["blacklisted"], true);

        let r = route_ui(&backend, "POST", &format!("/v1/ui/sta/{mac}/kick"), b"{}").await;
        assert!(String::from_utf8_lossy(&r).starts_with("HTTP/1.1 200"), "{}", String::from_utf8_lossy(&r));
        let desired = crate::api::route(&store, "GET", "/v1/agent/desired", b"", false, Some("ap1"), None).await;
        let split = desired.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let dv: serde_json::Value = serde_json::from_slice(&desired[split + 4..]).unwrap();
        assert_eq!(dv["client_actions"][0]["action"], "kick");
        assert_eq!(dv["blacklist"][0]["mac"], mac);

        let r = route_ui(&backend, "POST", &format!("/v1/ui/sta/{mac}/reauth"), b"{}").await;
        assert!(String::from_utf8_lossy(&r).starts_with("HTTP/1.1 200"));
        let desired = crate::api::route(&store, "GET", "/v1/agent/desired", b"", false, Some("ap1"), None).await;
        let split = desired.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let dv: serde_json::Value = serde_json::from_slice(&desired[split + 4..]).unwrap();
        assert_eq!(dv["client_actions"][0]["action"], "reauth");

        let r = route_ui(&backend, "DELETE", &format!("/v1/ui/sta/{mac}/blacklist"), b"{}").await;
        assert!(String::from_utf8_lossy(&r).starts_with("HTTP/1.1 200"));
        assert!(!mgr.active_text().unwrap().contains("02:00:00:00:00:71"), "{}", mgr.active_text().unwrap());
        let list = json(&route_ui(&backend, "GET", "/v1/ui/blacklist", b"").await);
        assert!(list["entries"].as_array().unwrap().is_empty());
        let bad = route_ui(&backend, "POST", "/v1/ui/sta/not-a-mac/blacklist", b"{}").await;
        assert!(String::from_utf8_lossy(&bad).starts_with("HTTP/1.1 400"));
    }

    #[tokio::test]
    async fn locate_route_queues_ap_request_and_reports_observations() {
        let (mgr, _dir) = manager("locate-ui");
        let store = Arc::new(StateStore::new("controller0"));
        let backend = UiBackend::Local { store: &store, config: &mgr };
        let mac = "02:00:00:00:00:81";
        store.set_local(
            StateKey::UserField { client: mac.into(), field: "ap".into() },
            serde_json::json!("ap1"),
            None,
        );
        store.set_local(
            StateKey::UserField { client: mac.into(), field: "iface".into() },
            serde_json::json!("w2v5"),
            None,
        );
        let r = route_ui(&backend, "POST", &format!("/v1/ui/locate/{mac}"), b"{}").await;
        assert!(String::from_utf8_lossy(&r).starts_with("HTTP/1.1 200"), "{}", String::from_utf8_lossy(&r));
        let req = store
            .get(&StateKey::UserField { client: "ap:ap1".into(), field: "loc_req".into() }, now_ms())
            .expect("loc_req queued");
        assert_eq!(req["mac"], mac);
        assert_eq!(req["iface"], "w2v5");
        assert!(req["seq"].as_u64().is_some());
        assert_eq!(req["request_beacon"], true);
        assert_eq!(req["request_ranging"], false);
        assert_eq!(req["request_bearing"], true);
        assert!(req["range_responders"].as_array().unwrap().is_empty());

        crate::locate::record_observations(
            &store,
            mac,
            &[crate::locate::Observation {
                bssid: "02:00:00:00:06:01".into(),
                rcpi: 120,
            }],
        );
        crate::locate::record_bearing_observations(
            &store,
            mac,
            &[crate::locate::BearingObservation {
                bssid: "02:00:00:00:06:01".into(),
                phase_deg: 20.0,
                sigma_deg: 10.0,
                frequency_mhz: 5180.0,
                method: "cfr".into(),
            }],
        );
        let r = route_ui(&backend, "GET", &format!("/v1/ui/locate/{mac}"), b"").await;
        assert!(String::from_utf8_lossy(&r).starts_with("HTTP/1.1 200"));
        let v = json(&r);
        assert_eq!(v["observed"], 1);
        assert_eq!(v["bearings"], 1);
        assert!(!v["anchor_rows"].as_array().unwrap().is_empty(), "{v}");
        assert!(v["fix"].is_null(), "one observation is not enough for a fix");
        assert_eq!(v["coarse"], false);

        // A client without 11k support gets a coarse serving-AP fix after one
        // AP poll interval instead of polling forever.
        store.set_local(
            StateKey::UserField { client: "ap:ap1".into(), field: "fleet".into() },
            serde_json::json!({"floor": "1", "position": "2000,5000"}),
            None,
        );
        let old_seq = now_ms().saturating_sub(40_000);
        store.set_local(
            StateKey::UserField { client: "ap:ap1".into(), field: "loc_req".into() },
            serde_json::json!({"mac": mac, "iface": "w2v5", "seq": old_seq}),
            Some(now_ms() + 60_000),
        );
        store.set_local(
            StateKey::UserField { client: mac.into(), field: "beacon_obs".into() },
            serde_json::json!({"02:00:00:00:06:01": {"rcpi": 120, "at_ms": old_seq}}),
            None,
        );
        let r = route_ui(&backend, "GET", &format!("/v1/ui/locate/{mac}"), b"").await;
        let v = json(&r);
        assert_eq!(v["coarse"], true, "{v}");
        assert_eq!(v["fix"]["floor"], "1");
        assert_eq!(v["fix"]["x"], 2.0);
        assert_eq!(v["fix"]["y"], 5.0);
        assert_eq!(v["fix"]["radius_m"], 20.0);
    }

    #[tokio::test]
    async fn locate_request_always_combines_rrm_and_ranging_for_ftm_responders() {
        let (mgr, _dir) = manager("locate-ftm");
        let store = Arc::new(StateStore::new("controller0"));
        let fp = crate::rf::Floorplan {
            floor: "1".into(), site: "s".into(), holes: vec![], name: "F".into(),
            width_m: 20.0, height_m: 20.0, image_svg: None,
            background: None,
            walls: vec![],
            ap_placements: vec![
                crate::rf::ApPlacement {
                    ap: "ap1".into(), x: 2.0, y: 2.0, height_m: 3.0,
                    facing_deg: None, azimuth_deg: None, elevation_deg: Some(-90.0),
                    tx_power_dbm: Some(20.0), antenna_gain_dbi: Some(3.0), antenna_profile: None,
                },
                crate::rf::ApPlacement {
                    ap: "ap2".into(), x: 8.0, y: 2.0, height_m: 3.0,
                    facing_deg: None, azimuth_deg: None, elevation_deg: Some(-90.0),
                    tx_power_dbm: Some(20.0), antenna_gain_dbi: Some(3.0), antenna_profile: None,
                },
            ],
            areas: Vec::new(),
            default_wall_profile: None, default_wall_attenuation_db: 3.0,
            floor_attenuation_db: 12.0,
        };
        crate::rf::save_floorplan(&store, &fp).unwrap();
        crate::neighbor::set_ap_bss(&store, "ap1", &[
            crate::neighbor::BssEntry {
                iface: "w6v5".into(), bssid: "02:00:00:00:00:01".into(), ssid: "net".into(),
                op_class: 134, channel: 5, ftm_responder: true,
            },
            crate::neighbor::BssEntry {
                iface: "w6v2".into(), bssid: "02:00:00:00:00:11".into(), ssid: "net".into(),
                op_class: 81, channel: 1, ftm_responder: false,
            },
            crate::neighbor::BssEntry {
                iface: "w6v5_2".into(), bssid: "02:00:00:00:00:21".into(), ssid: "guest".into(),
                op_class: 134, channel: 5, ftm_responder: false,
            },
        ]);
        crate::neighbor::set_ap_bss(&store, "ap2", &[
            crate::neighbor::BssEntry {
                iface: "w6v5".into(), bssid: "02:00:00:00:00:02".into(), ssid: "net".into(),
                op_class: 134, channel: 5, ftm_responder: true,
            },
            crate::neighbor::BssEntry {
                iface: "w6v2".into(), bssid: "02:00:00:00:00:12".into(), ssid: "net".into(),
                op_class: 81, channel: 1, ftm_responder: false,
            },
        ]);
        let mac = "02:00:00:00:00:81";
        store.set_local(
            StateKey::UserField { client: mac.into(), field: "ap".into() },
            serde_json::json!("ap1"), None,
        );
        store.set_local(
            StateKey::UserField { client: mac.into(), field: "iface".into() },
            serde_json::json!("w6v5"), None,
        );
        let backend = UiBackend::Local { store: &store, config: &mgr };
        let r = route_ui(&backend, "POST", &format!("/v1/ui/locate/{mac}"), b"{}").await;
        assert!(String::from_utf8_lossy(&r).starts_with("HTTP/1.1 200"));
        let req = store
            .get(&StateKey::UserField { client: "ap:ap1".into(), field: "loc_req".into() }, now_ms())
            .expect("loc_req queued");
        assert_eq!(req["request_beacon"], true);
        assert_eq!(req["request_ranging"], true);
        assert_eq!(req["request_bearing"], true);
        let responders = req["range_responders"].as_array().unwrap();
        assert_eq!(responders.len(), 2, "own + neighbor FTM responder: {req}");
        assert!(responders.iter().any(|v| v == "02:00:00:00:00:01"));
        assert!(responders.iter().any(|v| v == "02:00:00:00:00:02"));
        assert_eq!(req["min_range_responders"], 2);
        let peer = store
            .get(&StateKey::UserField { client: "ap:ap2".into(), field: "loc_req".into() }, now_ms())
            .expect("peer AP loc_req queued");
        assert_eq!(peer["mac"], mac);
        assert_eq!(peer["iface"], "w6v5");
        assert_eq!(peer["request_beacon"], false);
        assert_eq!(peer["request_bearing"], true);
        let r = route_ui(&backend, "GET", "/v1/ui/floorplans/1/verify/progress", b"").await;
        assert!(String::from_utf8_lossy(&r).starts_with("HTTP/1.1 200"));
        let v = json(&r);
        assert_eq!(v["total_aps"], 2, "{v}");
        assert_eq!(v["total_pairs"], 4, "two APs across 2g and 5g: {v}");
        let r = route_ui(&backend, "POST", "/v1/ui/floorplans/1/verify", b"{}").await;
        assert!(String::from_utf8_lossy(&r).starts_with("HTTP/1.1 200"));
        let v = json(&r);
        assert_eq!(v["aps"].as_array().unwrap().len(), 2, "{v}");
        let peer = store
            .get(&StateKey::UserField { client: "ap:ap2".into(), field: "loc_req".into() }, now_ms())
            .expect("floor verify loc_req for ap2");
        assert_eq!(peer["request_bearing"], true);
        assert_eq!(peer["iface"], "", "verify must cover every radio band");
        let mut peer_targets = vec![peer["mac"].as_str().unwrap().to_string()];
        peer_targets.extend(peer["range_responders"].as_array().unwrap().iter().map(|v| v.as_str().unwrap().to_string()));
        assert!(peer_targets.iter().any(|v| v == "02:00:00:00:00:01"), "{peer}");
        assert!(peer_targets.iter().any(|v| v == "02:00:00:00:00:11"), "{peer}");
        assert!(!peer_targets.iter().any(|v| v == "02:00:00:00:00:21"), "one BSS per radio: {peer}");
        let own = store
            .get(&StateKey::UserField { client: "ap:ap1".into(), field: "loc_req".into() }, now_ms())
            .expect("floor verify loc_req for ap1");
        assert_eq!(own["iface"], "", "verify must cover every radio band");
        let mut own_targets = vec![own["mac"].as_str().unwrap().to_string()];
        own_targets.extend(own["range_responders"].as_array().unwrap().iter().map(|v| v.as_str().unwrap().to_string()));
        assert!(own_targets.iter().any(|v| v == "02:00:00:00:00:02"), "{own}");
        assert!(own_targets.iter().any(|v| v == "02:00:00:00:00:12"), "{own}");
        let r = route_ui(&backend, "POST", "/v1/ui/floorplans/1/calibrate", b"{}").await;
        assert!(String::from_utf8_lossy(&r).starts_with("HTTP/1.1 200"));
        let v = json(&r);
        assert!(v["updated"].as_array().is_some(), "{v}");
        assert!(v["conflicts"].as_array().is_some(), "{v}");
        assert!(v["skipped"].as_array().is_some(), "{v}");
        let ap_body = serde_json::json!({"ap": "ap1"}).to_string();
        let r = route_ui(&backend, "POST", "/v1/ui/floorplans/1/calibrate", ap_body.as_bytes()).await;
        assert!(String::from_utf8_lossy(&r).starts_with("HTTP/1.1 200"));
        let bad_body = serde_json::json!({"ap": "not-placed"}).to_string();
        let r = route_ui(&backend, "POST", "/v1/ui/floorplans/1/calibrate", bad_body.as_bytes()).await;
        assert!(String::from_utf8_lossy(&r).starts_with("HTTP/1.1 400"));
    }

    #[tokio::test]
    async fn calibration_channel_override_requires_confirmation_and_stages_all_bands() {
        let (mgr, _dir) = manager("calchannels");
        let store = Arc::new(StateStore::new("controller0"));
        let fp = crate::rf::Floorplan {
            floor: "1".into(), site: "s".into(), holes: vec![], name: "F".into(),
            width_m: 20.0, height_m: 20.0, image_svg: None, background: None,
            walls: vec![],
            ap_placements: vec![crate::rf::ApPlacement {
                ap: "ap1".into(), x: 2.0, y: 2.0, height_m: 3.0,
                facing_deg: None, azimuth_deg: None, elevation_deg: Some(-90.0),
                tx_power_dbm: Some(20.0), antenna_gain_dbi: Some(3.0), antenna_profile: None,
            }],
            areas: Vec::new(),
            default_wall_profile: None, default_wall_attenuation_db: 3.0,
            floor_attenuation_db: 12.0,
        };
        crate::rf::save_floorplan(&store, &fp).unwrap();
        let backend = UiBackend::Local { store: &store, config: &mgr };
        let r = route_ui(&backend, "POST", "/v1/ui/floorplans/1/calibration-channels", b"{}").await;
        assert!(String::from_utf8_lossy(&r).starts_with("HTTP/1.1 400"));
        let r = route_ui(
            &backend, "POST", "/v1/ui/floorplans/1/calibration-channels",
            br#"{"confirm":true}"#,
        ).await;
        assert!(String::from_utf8_lossy(&r).starts_with("HTTP/1.1 200"), "{}", String::from_utf8_lossy(&r));
        let v = json(&r);
        let changes = v["changes"].as_array().unwrap();
        assert_eq!(changes.len(), 2, "2g and 5g radios on ap1: {v}");
        assert!(changes.iter().any(|c| c["band"] == "2g" && c["channel"] == 1 && c["txpower_dbm"] == 20));
        assert!(changes.iter().any(|c| c["band"] == "5g" && c["channel"] == 36 && c["txpower_dbm"] == 20));
        let diff = v["diff"].as_str().unwrap_or("");
        assert!(diff.contains("channel 1"), "{diff}");
        assert!(diff.contains("channel 36"), "{diff}");
        assert!(diff.contains("txpower 20"), "{diff}");
    }

    #[tokio::test]
    async fn ui_responses_include_vlan_names_for_display() {
        let (mgr, _dir) = manager("vlanname");
        mgr.set_path("vlan.office.vlan-id", "100").unwrap();
        let store = Arc::new(StateStore::new("controller0"));
        let backend = UiBackend::Local { store: &store, config: &mgr };
        let overview = json(&route_ui(&backend, "GET", "/v1/ui/overview", b"").await);
        assert_eq!(overview["vlan_names"]["100"], "office");
        let dashboard = json(&route_ui(&backend, "GET", "/v1/ui/dashboard", b"").await);
        assert_eq!(dashboard["vlan_names"]["100"], "office");
        let history = json(&route_ui(&backend, "GET", "/v1/ui/sta-history?range=86400", b"").await);
        assert_eq!(history["vlan_names"]["100"], "office");
    }

    #[tokio::test]
    async fn overview_route_filters_clients_by_q() {
        let (mgr, _dir) = manager("ovq");
        let store = Arc::new(StateStore::new("controller0"));
        store.set_local(
            StateKey::UserField { client: "02:00:00:00:00:21".into(), field: "identity".into() },
            serde_json::json!({"radius_user": "alice", "outer_identity": "alice@corp"}),
            None,
        );
        store.set_local(
            StateKey::UserField { client: "02:00:00:00:00:22".into(), field: "ap".into() },
            serde_json::json!("ap9"),
            None,
        );
        let backend = UiBackend::Local { store: &store, config: &mgr };
        let all = json(&route_ui(&backend, "GET", "/v1/ui/overview", b"").await);
        assert_eq!(all["users"].as_array().unwrap().len(), 2);
        assert_eq!(all["clients_total"], 2, "unfiltered total exact");
        let hit = json(&route_ui(&backend, "GET", "/v1/ui/overview?q=alice", b"").await);
        let macs: Vec<&str> = hit["users"].as_array().unwrap().iter().map(|u| u["mac"].as_str().unwrap()).collect();
        assert_eq!(macs, vec!["02:00:00:00:00:21"], "q filters by identity: {macs:?}");
        assert_eq!(hit["clients_total"], 2, "total stays exact even when filtered");
        let miss = json(&route_ui(&backend, "GET", "/v1/ui/overview?q=nomatch", b"").await);
        assert_eq!(miss["users"].as_array().unwrap().len(), 0);
    }

    #[tokio::test]
    async fn mdns_inventory_approval_is_per_vlan_row() {
        let (mgr, _dir) = manager("mdnsinv");
        let store = Arc::new(StateStore::new("controller0"));
        let now = crate::now_ms();
        // The printer observed on VLAN 5 and on VLAN 105.
        for vlan in [5u16, 105] {
            store.set_local(
                StateKey::UserField { client: format!("mdns:vlan:{vlan}"), field: "devices".into() },
                serde_json::json!({"devices": {"aa:bb:cc:dd:ee:ff": {
                    "mac": "aa:bb:cc:dd:ee:ff", "vlan": vlan,
                    "first_seen_ms": now, "last_seen_ms": now,
                    "services": {"_ipp._tcp": {"instances": [], "hostnames": [], "txt": [], "last_seen_ms": now}},
                }}}),
                None,
            );
        }
        // Two entries for the same MAC — one per VLAN, with DIFFERENT
        // lookup areas — must stay fully isolated.
        let base = std::fs::read_to_string(&mgr.fleet_path).unwrap();
        let staged = crate::config::set_config_path(&base, "area.lobby", "").unwrap();
        let staged = crate::config::set_config_path(&staged, "area.warehouse", "").unwrap();
        let staged = crate::config::set_config_path(
            &staged, "mdns-device.printer-v5.mac", "AA:BB:CC:DD:EE:FF").unwrap();
        let staged = crate::config::set_config_path(
            &staged, "mdns-device.printer-v5.lookup-area", "lobby").unwrap();
        let staged = crate::config::set_config_path(
            &staged, "mdns-device.printer-v5.service", "_ipp._tcp").unwrap();
        let staged = crate::config::set_config_path(
            &staged, "mdns-device.printer-v5.vlan", "5").unwrap();
        let staged = crate::config::set_config_path(
            &staged, "mdns-device.printer-v105.mac", "AA:BB:CC:DD:EE:FF").unwrap();
        let staged = crate::config::set_config_path(
            &staged, "mdns-device.printer-v105.lookup-area", "warehouse").unwrap();
        let staged = crate::config::set_config_path(
            &staged, "mdns-device.printer-v105.service", "_ipp._tcp").unwrap();
        let staged = crate::config::set_config_path(
            &staged, "mdns-device.printer-v105.vlan", "105").unwrap();
        mgr.load_override(&staged).unwrap();
        mgr.commit("test", None, None).unwrap();

        let backend = UiBackend::Local { store: &store, config: &mgr };
        let inv = json(&route_ui(&backend, "GET", "/v1/ui/mdns/inventory", b"").await);
        let rows: Vec<&serde_json::Value> = inv["devices"].as_array().unwrap()
            .iter().filter(|d| d["mac"] == "aa:bb:cc:dd:ee:ff").collect();
        assert_eq!(rows.len(), 2, "both observations present: {rows:?}");
        for r in rows {
            let approved = r["approved"].as_bool().unwrap();
            let vlan = r["vlan"].as_u64().unwrap();
            let areas = r["lookup_areas"].as_array().unwrap().iter()
                .map(|a| a.as_str().unwrap()).collect::<Vec<_>>();
            if vlan == 5 {
                assert!(approved, "vlan 5 row must be approved: {r}");
                assert_eq!(areas, vec!["lobby"], "vlan 5 row shows only its own entry's areas: {r}");
            } else {
                assert!(approved, "vlan 105 row is whitelisted too: {r}");
                assert_eq!(areas, vec!["warehouse"], "vlan 105 row shows only its own entry's areas: {r}");
            }
        }
    }

    #[tokio::test]
    async fn ui_works_without_client_certificate_and_serves_dashboard() {
        let (mgr, _dir) = manager("auth");
        let store = Arc::new(StateStore::new("controller0"));
        let overview = route_ui(&UiBackend::Local { store: &store, config: &mgr }, "GET", "/v1/ui/overview", b"").await;
        assert!(String::from_utf8_lossy(&overview).contains("200 OK"));
        let dashboard = route_ui(&UiBackend::Local { store: &store, config: &mgr }, "GET", "/v1/ui/dashboard", b"").await;
        let dv = json(&dashboard);
        assert!(dv.get("clients_by_band").is_some());
        assert!(dv.get("top_channels_by_airtime").is_some());
        let page = route_ui(&UiBackend::Local { store: &store, config: &mgr }, "GET", "/ui", b"").await;
        let text = String::from_utf8_lossy(&page);
        assert!(text.contains("text/html"));
        assert!(text.contains("Overview"));
        assert!(text.contains("Floorplan"));
        let page_admin = route_ui(&UiBackend::Local { store: &store, config: &mgr }, "GET", "/ui", b"").await;
        assert!(String::from_utf8_lossy(&page_admin).contains("200 OK"));
    }

    #[tokio::test]
    async fn floorplan_worker_import_apply_and_scale() {
        let store = Arc::new(StateStore::new("ctl"));
        let tmp = std::env::temp_dir().join(format!("wavetail-fp-ui-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        let fleet = tmp.join("fleet.kdl");
        std::fs::write(&fleet, "site \"lab\" {\n}\n").unwrap();
        let mgr = ConfigManager::new(store.clone(), fleet, crate::config::GitConfig { dir: None, mode: crate::config::GitMode::Local, remote: None, branch: "main".into(), push: false, poll_s: 30 });
        mgr.startup().unwrap();
        let svg = r#"<svg xmlns="http://www.w3.org/2000/svg" width="10m" height="5m" viewBox="0 0 100 50"><line x1="0" y1="0" x2="100" y2="0"/><line x1="100" y1="0" x2="100" y2="50"/></svg>"#;
        let b64 = {
            const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
            let mut out = String::new();
            for c in svg.as_bytes().chunks(3) {
                let b0 = u32::from(c[0]); let b1 = u32::from(*c.get(1).unwrap_or(&0)); let b2 = u32::from(*c.get(2).unwrap_or(&0));
                let n = (b0 << 16) | (b1 << 8) | b2;
                out.push(T[((n >> 18) & 63) as usize] as char);
                out.push(T[((n >> 12) & 63) as usize] as char);
                out.push(if c.len() > 1 { T[((n >> 6) & 63) as usize] as char } else { '=' });
                out.push(if c.len() > 2 { T[(n & 63) as usize] as char } else { '=' });
            }
            out
        };
        let body = serde_json::json!({"format":"svg","filename":"plan.svg","data_base64":b64}).to_string();
        let backend = UiBackend::Local { store: &store, config: &mgr };
        let resp = route_ui(&backend, "POST", "/v1/ui/floorplans/1/import", body.as_bytes()).await;
        let v = json(&resp);
        assert_eq!(v["floors"].as_array().unwrap().len(), 1, "worker import failed: {v}");
        let model = v.clone();
        let apply = serde_json::json!({"model": model}).to_string();
        let resp = route_ui(&backend, "POST", "/v1/ui/floorplans/import/apply", apply.as_bytes()).await;
        assert!(String::from_utf8_lossy(&resp).contains("200 OK"), "{}", String::from_utf8_lossy(&resp));
        let fp = find_floor_backend(&backend, "1").unwrap();
        assert_eq!(fp.walls.len(), 2);
        assert!(fp.image_svg.as_ref().unwrap().starts_with("<svg"));
        crate::assert_f64_eq!(fp.width_m, 10.0);
        let bg = route_ui(&backend, "GET", "/v1/ui/floorplans/1/background", b"").await;
        let bg_text = String::from_utf8_lossy(&bg);
        assert!(bg_text.contains("200 OK") && bg_text.contains("image/svg+xml"), "{bg_text}");
        let scale = serde_json::json!({"p1":{"x":0.0,"y":0.0},"p2":{"x":10000.0,"y":0.0},"known_mm":20000.0}).to_string();
        let resp = route_ui(&backend, "POST", "/v1/ui/floorplans/1/scale", scale.as_bytes()).await;
        assert!(String::from_utf8_lossy(&resp).contains("200 OK"));
        let fp = find_floor_backend(&backend, "1").unwrap();
        assert!((fp.width_m - 20.0).abs() < 1e-9);
        assert!(fp.background.is_some(), "imported background file reference must survive scale");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn synthetic_office_svg_import_keeps_full_sheet_and_truth_walls() {
        let (mgr, _dir) = manager("office-svg");
        let store = mgr.store.clone();
        let svg = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../tests/wavetail-stacked-offices/svg/00-open-plan.svg")
        ).unwrap();
        let body = serde_json::json!({"format":"svg","data":svg}).to_string();
        let backend = UiBackend::Local { store: &store, config: &mgr };
        let resp = route_ui(&backend, "POST", "/v1/ui/floorplans/0/import", body.as_bytes()).await;
        let v = json(&resp);
        assert_eq!(v["scale_source"], "svg_px_10mm", "{v}");
        let fp = v["floorplan"].clone();
        assert_eq!(fp["floor"], "0");
        assert!((fp["width_mm"].as_f64().unwrap() - 32000.0).abs() < 1e-6);
        assert!((fp["height_mm"].as_f64().unwrap() - 22000.0).abs() < 1e-6);
        assert_eq!(fp["walls"].as_array().unwrap().len(), 71);
        assert!(fp["image_svg"].as_str().unwrap().starts_with("<svg"));
        let bg = route_ui(&backend, "GET", "/v1/ui/floorplans/0/background", b"").await;
        let bg_text = String::from_utf8_lossy(&bg);
        assert!(bg_text.contains("200 OK") && bg_text.contains("image/svg+xml"), "{bg_text}");
        assert!(bg_text.contains("<path"), "original SVG background must be preserved");
    }

    #[tokio::test]
    async fn unplaced_fleet_ap_can_be_placed_on_floorplan() {
        let (mgr, _dir) = manager("place-ap");
        let store = mgr.store.clone();
        store.set_local(
            StateKey::UserField { client: "ap:unplaced-ap".into(), field: "fleet".into() },
            serde_json::json!({"model": "test"}),
            None,
        );
        let backend = UiBackend::Local { store: &store, config: &mgr };
        let floor = serde_json::json!({"width_mm":32000,"height_mm":22000}).to_string();
        let resp = route_ui(&backend, "POST", "/v1/ui/floorplans/0", floor.as_bytes()).await;
        assert!(String::from_utf8_lossy(&resp).contains("200 OK"));
        // UI omits `ap` in the body; the route fills it from the URL.
        let body = serde_json::json!({"x":3000,"y":4000,"height_mm":3000,"azimuth_deg":0.0,"elevation_deg":-90.0,"tx_power_dbm":null,"antenna_gain_dbi":3.0}).to_string();
        let resp = route_ui(&backend, "POST", "/v1/ui/floorplans/0/aps/unplaced-ap", body.as_bytes()).await;
        let v = json(&resp);
        assert_eq!(v["placement"]["ap"], "unplaced-ap", "{v}");
        let fp = find_floor_backend(&backend, "0").unwrap();
        assert_eq!(fp.ap_placements.len(), 1);
        assert_eq!(fp.ap_placements[0].ap, "unplaced-ap");
        let resp = route_ui(&backend, "GET", "/v1/ui/rf/aps", b"").await;
        let aps = json(&resp);
        assert!(aps["aps"].as_array().unwrap().iter().any(|a| a["ap"] == "unplaced-ap" && a["floor"] == "0"));
        // Move to another floor, then return to inventory, then place on two
        // floors to ensure the old placement is removed automatically.
        let floor1 = serde_json::json!({"width_mm":32000,"height_mm":22000}).to_string();
        let resp = route_ui(&backend, "POST", "/v1/ui/floorplans/1", floor1.as_bytes()).await;
        assert!(String::from_utf8_lossy(&resp).contains("200 OK"));
        let mv = serde_json::json!({"to_floor":"1","x":6000,"y":7000}).to_string();
        let resp = route_ui(&backend, "POST", "/v1/ui/floorplans/0/aps/unplaced-ap/move", mv.as_bytes()).await;
        assert_eq!(json(&resp)["moved_to"], "1");
        assert!(find_floor_backend(&backend, "0").unwrap().ap_placements.is_empty());
        let moved = find_floor_backend(&backend, "1").unwrap();
        let mp = moved.ap_placements.iter().find(|p| p.ap == "unplaced-ap").expect("unplaced AP placement");
        assert!((mp.x - 6.0).abs() < 1e-9);
        assert!((mp.y - 7.0).abs() < 1e-9);
        let resp = route_ui(&backend, "DELETE", "/v1/ui/floorplans/1/aps/unplaced-ap", b"").await;
        assert!(String::from_utf8_lossy(&resp).contains("200 OK"));
        assert!(!find_floor_backend(&backend, "1").unwrap().ap_placements.iter().any(|p| p.ap == "unplaced-ap"));
        let resp = route_ui(&backend, "GET", "/v1/ui/rf/aps", b"").await;
        assert!(json(&resp)["fleet_aps"].as_array().unwrap().iter().any(|a| a["name"] == "unplaced-ap"));
        let resp = route_ui(&backend, "POST", "/v1/ui/floorplans/0/aps/unplaced-ap", body.as_bytes()).await;
        assert!(String::from_utf8_lossy(&resp).contains("200 OK"));
        let resp = route_ui(&backend, "POST", "/v1/ui/floorplans/1/aps/unplaced-ap", body.as_bytes()).await;
        assert!(String::from_utf8_lossy(&resp).contains("200 OK"));
        assert!(!find_floor_backend(&backend, "0").unwrap().ap_placements.iter().any(|p| p.ap == "unplaced-ap"), "placing on floor 1 must remove floor 0 placement");
        assert!(find_floor_backend(&backend, "1").unwrap().ap_placements.iter().any(|p| p.ap == "unplaced-ap"));
    }

    #[tokio::test]
    async fn planned_ap_planning_and_assignment() {
        let (mgr, _dir) = manager("planned");
        let store = mgr.store.clone();
        let backend = UiBackend::Local { store: &store, config: &mgr };
        let fp_body = serde_json::json!({"name":"Ground","width_mm":20000,"height_mm":10000,"floor_attenuation_db":12.0}).to_string();
        let resp = route_ui(&backend, "POST", "/v1/ui/floorplans/1", fp_body.as_bytes()).await;
        assert!(String::from_utf8_lossy(&resp).contains("200 OK"), "{}", String::from_utf8_lossy(&resp));
        // Invalid planned AP is rejected.
        let bad = serde_json::json!({"name":"bad","radios":[]}).to_string();
        let resp = route_ui(&backend, "POST", "/v1/ui/planned-aps", bad.as_bytes()).await;
        assert!(String::from_utf8_lossy(&resp).contains("400"));
        // HT (11n) planned radios are accepted too, not only HE.
        let ht = serde_json::json!({"name":"planned-ht","groups":["g"],"radios":[
            {"band":"2g","htmode":"HT40","country":"NL","tx_power_dbm":20.0,"allowed_channels":[1,5,9,13]}
        ]}).to_string();
        let resp = route_ui(&backend, "POST", "/v1/ui/planned-aps", ht.as_bytes()).await;
        assert!(String::from_utf8_lossy(&resp).contains("200 OK"), "{}", String::from_utf8_lossy(&resp));
        let resp = route_ui(&backend, "DELETE", "/v1/ui/planned-aps/planned-ht", b"").await;
        assert!(String::from_utf8_lossy(&resp).contains("200 OK"));
        let pa = serde_json::json!({"name":"planned-01","groups":["g"],"radios":[
            {"band":"2g","htmode":"HE40","country":"NL","tx_power_dbm":20.0,"allowed_channels":[1,5,9,13]},
            {"band":"5g","htmode":"HE80","country":"NL","tx_power_dbm":20.0,"allowed_channels":[36,52]}
        ]}).to_string();
        let resp = route_ui(&backend, "POST", "/v1/ui/planned-aps", pa.as_bytes()).await;
        assert!(String::from_utf8_lossy(&resp).contains("200 OK"), "{}", String::from_utf8_lossy(&resp));
        let place = serde_json::json!({"x":5000,"y":5000,"height_mm":3000,"azimuth_deg":0.0,"elevation_deg":-90.0,"tx_power_dbm":20.0,"antenna_gain_dbi":3.0}).to_string();
        let resp = route_ui(&backend, "POST", "/v1/ui/floorplans/1/aps/planned-01", place.as_bytes()).await;
        assert!(String::from_utf8_lossy(&resp).contains("200 OK"), "{}", String::from_utf8_lossy(&resp));
        let resp = route_ui(&backend, "GET", "/v1/ui/rf/aps", b"").await;
        let aps = json(&resp);
        assert!(aps["planned_aps"].as_array().unwrap().iter().any(|a| a["name"] == "planned-01"));
        let p2 = aps["aps"].as_array().unwrap().iter().find(|a| a["ap"] == "planned-01" && a["band"] == "2g").unwrap();
        assert_eq!(p2["htmode"], "HE40");
        let p5 = aps["aps"].as_array().unwrap().iter().find(|a| a["ap"] == "planned-01" && a["band"] == "5g").unwrap();
        assert_eq!(p5["htmode"], "HE80");
        // Plan includes the planned AP and apply persists channel/power in
        // planned state without touching fleet config.
        let resp = route_ui(&backend, "POST", "/v1/ui/rf/plan", br#"{"step_m":2.0,"history_days":7}"#).await;
        let plan = json(&resp);
        assert!(plan["changes"].as_array().unwrap().iter().any(|c| c["ap"] == "planned-01" && c["band"] == "5g"));
        let apply_body = serde_json::json!({"plan": plan, "approve": true}).to_string();
        let resp = route_ui(&backend, "POST", "/v1/ui/rf/apply", apply_body.as_bytes()).await;
        let applied = json(&resp);
        assert_eq!(applied["status"], "candidate_updated", "{applied}");
        assert!(!mgr.candidate_text().unwrap().contains("auto-ap1-5g"));
        let resp = route_ui(&backend, "GET", "/v1/ui/planned-aps", b"").await;
        let pa_after = json(&resp);
        let p5 = pa_after["planned_aps"][0]["radios"].as_array().unwrap().iter().find(|r| r["band"] == "5g").unwrap();
        assert!(p5["channel"].as_u64().is_some(), "planned radio channel persisted: {pa_after}");
        // Assigning to a provisioned AP moves the placement and removes the
        // planned placeholder.
        let assign = serde_json::json!({"to":"ap1"}).to_string();
        let resp = route_ui(&backend, "POST", "/v1/ui/planned-aps/planned-01/assign", assign.as_bytes()).await;
        assert!(String::from_utf8_lossy(&resp).contains("200 OK"), "{}", String::from_utf8_lossy(&resp));
        assert_eq!(find_floor_backend(&backend, "1").unwrap().ap_placements[0].ap, "ap1");
        let resp = route_ui(&backend, "GET", "/v1/ui/planned-aps", b"").await;
        assert!(json(&resp)["planned_aps"].as_array().unwrap().is_empty());
        // Long-term history route is available even without ClickHouse.
        let resp = route_ui(&backend, "GET", "/v1/ui/rf/channel-history?days=7", b"").await;
        let h = json(&resp);
        assert_eq!(h["days"], 7);
        assert!(h["channels"].is_array());
    }

    #[tokio::test]
    async fn areas_crud_assign_and_clients_by_area() {
        let (mgr, _dir) = manager("areas");
        let store = mgr.store.clone();
        let backend = UiBackend::Local { store: &store, config: &mgr };
        // Create two areas.
        let r = route_ui(&backend, "POST", "/v1/ui/areas/lobby",
            br#"{"description":"front desk"}"#).await;
        assert!(String::from_utf8_lossy(&r).contains("200 OK"), "{}", String::from_utf8_lossy(&r));
        let r = route_ui(&backend, "POST", "/v1/ui/areas/warehouse", b"{}").await;
        assert!(String::from_utf8_lossy(&r).contains("200 OK"));
        // Invalid name rejected.
        let r = route_ui(&backend, "POST", "/v1/ui/areas/bad%20name", b"{}").await;
        assert!(String::from_utf8_lossy(&r).contains("400"));
        // Assign ap1 to lobby (BASE-like manager fleet has ap1).
        let r = route_ui(&backend, "POST", "/v1/ui/aps/ap1/area", br#"{"area":"lobby"}"#).await;
        assert!(String::from_utf8_lossy(&r).contains("200 OK"), "{}", String::from_utf8_lossy(&r));
        let fleet = crate::fleet::parse_kdl(&mgr.candidate_text().unwrap()).unwrap();
        assert_eq!(fleet.aps.iter().find(|a| a.name == "ap1").unwrap().area.as_deref(), Some("lobby"));
        // rf/aps lists the areas and the AP's assignment.
        let resp = route_ui(&backend, "GET", "/v1/ui/rf/aps", b"").await;
        let v = json(&resp);
        let areas = v["areas"].as_array().unwrap();
        let lobby = areas.iter().find(|a| a["name"] == "lobby").unwrap();
        assert_eq!(lobby["aps"][0], "ap1");
        assert!(v["fleet_aps"].as_array().unwrap().iter()
            .any(|a| a["name"] == "ap1" && a["area"] == "lobby"));
        // Unassign.
        let r = route_ui(&backend, "POST", "/v1/ui/aps/ap1/area", br#"{"area":""}"#).await;
        assert!(String::from_utf8_lossy(&r).contains("200 OK"));
        let fleet = crate::fleet::parse_kdl(&mgr.candidate_text().unwrap()).unwrap();
        assert!(fleet.aps.iter().find(|a| a.name == "ap1").unwrap().area.is_none());
        // Re-assign then delete the area: the reference is stripped too.
        route_ui(&backend, "POST", "/v1/ui/aps/ap1/area", br#"{"area":"warehouse"}"#).await;
        let r = route_ui(&backend, "DELETE", "/v1/ui/areas/warehouse", b"").await;
        assert!(String::from_utf8_lossy(&r).contains("200 OK"), "delete: {}", String::from_utf8_lossy(&r));
        let fleet = crate::fleet::parse_kdl(&mgr.candidate_text().unwrap()).unwrap();
        assert!(fleet.aps.iter().find(|a| a.name == "ap1").unwrap().area.is_none());
        assert!(!fleet.areas.contains_key("warehouse"));
        // Deleting an unknown area 404s.
        let r = route_ui(&backend, "DELETE", "/v1/ui/areas/ghost", b"").await;
        assert!(String::from_utf8_lossy(&r).contains("404"));
    }

    #[tokio::test]
    async fn floorplan_area_polygon_draw_assign_and_delete() {
        let (mgr, _dir) = manager("area-poly");
        let store = mgr.store.clone();
        let backend = UiBackend::Local { store: &store, config: &mgr };
        let fp_body = serde_json::json!({"name":"Ground","width_mm":20000,"height_mm":10000}).to_string();
        let resp = route_ui(&backend, "POST", "/v1/ui/floorplans/1", fp_body.as_bytes()).await;
        assert!(String::from_utf8_lossy(&resp).contains("200 OK"));
        // The area must exist in config before a boundary can be drawn.
        let r = route_ui(&backend, "POST", "/v1/ui/areas/lobby", br#"{"description":"front"}"#).await;
        assert!(String::from_utf8_lossy(&r).contains("200 OK"), "{}", String::from_utf8_lossy(&r));
        // Draw a rectangle boundary covering x 0..10, y 0..5.
        let poly = serde_json::json!({"area":"lobby","points":[[0,0],[10000,0],[10000,5000],[0,5000]]}).to_string();
        let r = route_ui(&backend, "POST", "/v1/ui/floorplans/1/areas", poly.as_bytes()).await;
        assert!(String::from_utf8_lossy(&r).contains("200 OK"), "{}", String::from_utf8_lossy(&r));
        let v = json(&r);
        assert_eq!(v["areas"].as_array().unwrap().len(), 1);
        assert_eq!(v["areas"][0]["area"], "lobby");
        assert_eq!(v["areas"][0]["points"][1]["x"].as_f64(), Some(10000.0));
        assert_eq!(v["areas"][0]["points"][1]["y"].as_f64(), Some(0.0));
        // Unknown area rejected; malformed points rejected.
        let r = route_ui(&backend, "POST", "/v1/ui/floorplans/1/areas", br#"{"area":"ghost","points":[[0,0],[1000,1000],[2000,2000]]}"#).await;
        assert!(String::from_utf8_lossy(&r).contains("400"));
        let r = route_ui(&backend, "POST", "/v1/ui/floorplans/1/areas", br#"{"area":"lobby","points":[[0,0]]}"#).await;
        assert!(String::from_utf8_lossy(&r).contains("400"), "{}", String::from_utf8_lossy(&r));
        // Place an AP inside the polygon (needs fleet AP; use the manager fleet).
        let place = serde_json::json!({"x":3000,"y":2000,"height_mm":3000}).to_string();
        let r = route_ui(&backend, "POST", "/v1/ui/floorplans/1/aps/ap1", place.as_bytes()).await;
        assert!(String::from_utf8_lossy(&r).contains("200 OK"), "{}", String::from_utf8_lossy(&r));
        let r = route_ui(&backend, "POST", "/v1/ui/floorplans/1/areas/lobby/assign", b"{}").await;
        assert!(String::from_utf8_lossy(&r).contains("200 OK"), "{}", String::from_utf8_lossy(&r));
        let v = json(&r);
        assert_eq!(v["inside"].as_array().unwrap().len(), 1, "{v}");
        assert_eq!(v["assigned"].as_array().unwrap().len(), 1, "{v}");
        // The staged assignment is the normal config path.
        let cf = crate::fleet::parse_kdl(&mgr.candidate_text().unwrap()).unwrap();
        assert_eq!(cf.aps.iter().find(|a| a.name == "ap1").unwrap().area.as_deref(), Some("lobby"));
        // Drawing a second boundary for the same area replaces the first.
        let poly2 = serde_json::json!({"area":"lobby","points":[[1000,1000],[9000,1000],[9000,4000],[1000,4000]]}).to_string();
        let r = route_ui(&backend, "POST", "/v1/ui/floorplans/1/areas", poly2.as_bytes()).await;
        let v = json(&r);
        assert_eq!(v["areas"].as_array().unwrap().len(), 1, "{v}");
        // Delete the boundary.
        let r = route_ui(&backend, "DELETE", "/v1/ui/floorplans/1/areas/lobby", b"").await;
        assert!(String::from_utf8_lossy(&r).contains("200 OK"));
        let r = route_ui(&backend, "DELETE", "/v1/ui/floorplans/1/areas/lobby", b"").await;
        assert!(String::from_utf8_lossy(&r).contains("404"));
        // Area polygon validation: <3 points never persists.
        let r = route_ui(&backend, "POST", "/v1/ui/areas/yard", b"{}").await;
        assert!(String::from_utf8_lossy(&r).contains("200 OK"));
        let r = route_ui(&backend, "POST", "/v1/ui/floorplans/1/areas", br#"{"area":"yard","points":[[0,0],[1000,1000]]}"#).await;
        assert!(String::from_utf8_lossy(&r).contains("400"), "{}", String::from_utf8_lossy(&r));
    }

    #[tokio::test]
    async fn config_floorplan_background_loads_from_replicated_state_without_local_file() {
        let (mgr, _dir) = manager("fp-peer-bg");
        let store = mgr.store.clone();
        let svg = "<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 10 5'><path d='M0 0 L10 5'/></svg>";
        let name = "peer-only.svg";
        floorplan_import::register_svg_background(&store, name, svg);
        let fp_json = serde_json::json!({
            "floor":"0","site":"lab","holes":[],"name":"Ground",
            "width_m":10.0,"height_m":5.0,"image_svg":null,"background":name,
            "walls":[],"ap_placements":[],"areas":[],
            "default_wall_profile":null,"default_wall_attenuation_db":6.0,
            "floor_attenuation_db":12.0
        }).to_string();
        mgr.set_path("floorplan.\"0\"", &fp_json).unwrap();
        let backend = UiBackend::Local { store: &store, config: &mgr };
        let fp = find_floor_backend(&backend, "0").unwrap();
        assert_eq!(fp.background.as_deref(), Some(name));
        assert_eq!(fp.image_svg.as_deref(), Some(svg));
        let bg = route_ui(&backend, "GET", "/v1/ui/floorplans/0/background", b"").await;
        let text = String::from_utf8_lossy(&bg);
        assert!(text.contains("200 OK") && text.contains("image/svg+xml") && text.contains("<path"), "{text}");
    }

    #[tokio::test]
    async fn legacy_inline_floorplan_background_is_persisted_to_asset_file_and_reloaded() {
        let (mgr, _dir) = manager("fp-legacy-bg");
        let store = mgr.store.clone();
        let svg = r#"<svg xmlns="http://www.w3.org/2000/svg" width="10m" height="5m" viewBox="0 0 100 50"><path d="M0 0 L100 50"/></svg>"#;
        let legacy = Floorplan {
            floor: "0".into(), site: "lab".into(), holes: vec![], name: "Ground".into(),
            width_m: 10.0, height_m: 5.0, image_svg: Some(svg.into()), background: None,
            walls: Vec::new(), ap_placements: Vec::new(), areas: Vec::new(),
            default_wall_profile: None, default_wall_attenuation_db: 6.0,
            floor_attenuation_db: 12.0,
        };
        rf::save_floorplan(&store, &legacy).unwrap();
        let backend = UiBackend::Local { store: &store, config: &mgr };
        let patch = serde_json::json!({"name":"Ground edited","width_mm":10000,"height_mm":5000}).to_string();
        let resp = route_ui(&backend, "POST", "/v1/ui/floorplans/0", patch.as_bytes()).await;
        assert!(String::from_utf8_lossy(&resp).contains("200 OK"), "{}", String::from_utf8_lossy(&resp));
        let candidate = mgr.candidate_text().expect("floorplan save must stage a candidate");
        let parsed = crate::fleet::parse_kdl(&candidate).expect("candidate config must load");
        let saved = &parsed.floorplans["0"];
        let background = saved.background.clone().expect("background file reference required");
        assert!(background.ends_with(".svg"));
        assert_eq!(saved.image_svg.as_deref(), Some(svg), "controller must reload the background from the asset file");
        assert!(candidate.contains(&format!("background \"{background}\"")), "{candidate}");
        assert!(!candidate.contains("image_svg"), "inline SVG must not be written into fleet.kdl: {candidate}");
        let resp = route_ui(&backend, "POST", "/v1/ui/config/commit", br#"{"confirm":true}"#).await;
        assert!(String::from_utf8_lossy(&resp).contains("200 OK"), "{}", String::from_utf8_lossy(&resp));
        let loaded = find_floor_backend(&backend, "0").unwrap();
        assert_eq!(loaded.name, "Ground edited");
        assert_eq!(loaded.background.as_deref(), Some(background.as_str()));
        assert_eq!(loaded.image_svg.as_deref(), Some(svg));
    }

    #[tokio::test]
    async fn floorplan_edits_stage_candidate_and_commit_or_discard() {
        let (mgr, _dir) = manager("fp-candidate");
        let store = mgr.store.clone();
        let backend = UiBackend::Local { store: &store, config: &mgr };
        let fp_body = serde_json::json!({"name":"Ground","width_mm":20000,"height_mm":10000,"floor_attenuation_db":12.0}).to_string();
        let resp = route_ui(&backend, "POST", "/v1/ui/floorplans/1", fp_body.as_bytes()).await;
        assert!(String::from_utf8_lossy(&resp).contains("200 OK"), "{}", String::from_utf8_lossy(&resp));
        // Adding and dragging a wall stages a candidate floorplan record.
        let wall = serde_json::json!({"id":"","start":{"x":1000,"y":1000},"end":{"x":5000,"y":1000},"profile":null,"attenuation_db":null}).to_string();
        let resp = route_ui(&backend, "POST", "/v1/ui/floorplans/1/walls", wall.as_bytes()).await;
        assert!(String::from_utf8_lossy(&resp).contains("200 OK"), "{}", String::from_utf8_lossy(&resp));
        let fp = find_floor_backend(&backend, "1").unwrap();
        let wid = fp.walls[0].id.clone();
        let drag = serde_json::json!({"start":{"x":2000,"y":1500},"end":{"x":6000,"y":2000}}).to_string();
        let resp = route_ui(&backend, "POST", &format!("/v1/ui/floorplans/1/walls/{wid}"), drag.as_bytes()).await;
        assert!(String::from_utf8_lossy(&resp).contains("200 OK"), "{}", String::from_utf8_lossy(&resp));
        let fp = find_floor_backend(&backend, "1").unwrap();
        assert!((fp.walls[0].start.x - 2.0).abs() < 1e-6, "wall drag persisted");
        assert!((fp.walls[0].end.y - 2.0).abs() < 1e-6, "wall drag persisted");
        let candidate = mgr.candidate_text().expect("floorplan edit must create candidate");
        assert!(candidate.contains("floorplan {") && candidate.contains("floor \"1\""), "{candidate}");
        assert!(!candidate.contains("json \""), "floorplan must be structured KDL, not a JSON blob: {candidate}");
        let floor_block = candidate.split("floorplan {").nth(1).unwrap_or("");
        assert!(
            !floor_block.contains("\n\n"),
            "floorplan block must not contain blank lines: {candidate}"
        );
        assert!(
            candidate.contains("floor \"1\" {\n        name Ground\n        site lab\n        width-mm 20000\n        height-mm 10000\n"),
            "floorplan children must be compact and indented once: {candidate}"
        );
        let diff = mgr.compare().unwrap();
        assert!(diff.contains("floorplan") && diff.contains("floor \"1\""), "{diff}");
        // Discard restores the pre-edit floorplan view (no active floorplan).
        let resp = route_ui(&backend, "POST", "/v1/ui/config/discard", b"{}").await;
        assert!(String::from_utf8_lossy(&resp).contains("200 OK"));
        assert!(mgr.candidate_text().is_none());
        assert!(floor_map_backend(&backend).iter().all(|f| f.floor != "1"));
        // Re-stage and commit: active config carries the floorplan and applies it to state.
        let resp = route_ui(&backend, "POST", "/v1/ui/floorplans/1", fp_body.as_bytes()).await;
        assert!(String::from_utf8_lossy(&resp).contains("200 OK"));
        let resp = route_ui(&backend, "POST", "/v1/ui/config/commit", br#"{"confirm":true}"#).await;
        assert!(String::from_utf8_lossy(&resp).contains("200 OK"), "{}", String::from_utf8_lossy(&resp));
        assert!(mgr.active_text().unwrap().contains("floor \"1\""));
        assert!(find_floor_backend(&backend, "1").is_ok());
        assert!(store.get(
            &StateKey::UserField { client: "floorplan:1".into(), field: "config".into() },
            now_ms(),
        ).is_some(), "commit must publish floorplan to state");
    }

    #[tokio::test]
    async fn floorplan_ap_placement_syncs_fleet_config() {
        let (mgr, _dir) = manager("place-sync");
        let store = mgr.store.clone();
        let backend = UiBackend::Local { store: &store, config: &mgr };
        let fp_body = serde_json::json!({"name":"Ground","width_mm":20000,"height_mm":10000,"floor_attenuation_db":12.0}).to_string();
        let resp = route_ui(&backend, "POST", "/v1/ui/floorplans/1", fp_body.as_bytes()).await;
        assert!(String::from_utf8_lossy(&resp).contains("200 OK"));
        let place = serde_json::json!({"x":3000,"y":4000,"height_mm":3200,"azimuth_deg":15.0,"elevation_deg":-85.0,"tx_power_dbm":17.0,"antenna_gain_dbi":4.0,"antenna_profile":"wall-panel"}).to_string();
        let resp = route_ui(&backend, "POST", "/v1/ui/floorplans/1/aps/ap1", place.as_bytes()).await;
        assert!(String::from_utf8_lossy(&resp).contains("200 OK"), "{}", String::from_utf8_lossy(&resp));
        let cand = mgr.candidate_text().unwrap();
        let cf = crate::fleet::parse_kdl(&cand).unwrap();
        let ap = cf.aps.iter().find(|a| a.name == "ap1").unwrap();
        assert_eq!(ap.floor.as_deref(), Some("1"));
        assert_eq!(ap.position.as_deref(), Some("3000,4000"));
        assert_eq!(ap.azimuth, Some(15.0));
        assert_eq!(ap.elevation, Some(-85.0));
        assert_eq!(ap.tx_power_dbm, Some(17.0));
        assert_eq!(ap.antenna_gain_dbi, Some(4.0));
        assert_eq!(ap.antenna_profile.as_deref(), Some("wall-panel"));
        // Updating an existing placement's antenna profile must sync to config.
        let update = serde_json::json!({"x":3000,"y":4000,"height_mm":3200,"azimuth_deg":30.0,"elevation_deg":0.0,"tx_power_dbm":17.0,"antenna_gain_dbi":8.0,"antenna_profile":"directional"}).to_string();
        let resp = route_ui(&backend, "POST", "/v1/ui/floorplans/1/aps/ap1", update.as_bytes()).await;
        assert!(String::from_utf8_lossy(&resp).contains("200 OK"), "{}", String::from_utf8_lossy(&resp));
        let cf = crate::fleet::parse_kdl(&mgr.candidate_text().unwrap()).unwrap();
        let ap = cf.aps.iter().find(|a| a.name == "ap1").unwrap();
        assert_eq!(ap.antenna_profile.as_deref(), Some("directional"));
        assert_eq!(ap.azimuth, Some(30.0));
        assert_eq!(ap.antenna_gain_dbi, Some(8.0));
        // Returning to inventory clears the fleet placement fields.
        let resp = route_ui(&backend, "DELETE", "/v1/ui/floorplans/1/aps/ap1", b"").await;
        assert!(String::from_utf8_lossy(&resp).contains("200 OK"));
        let cf = crate::fleet::parse_kdl(&mgr.candidate_text().unwrap()).unwrap();
        let ap = cf.aps.iter().find(|a| a.name == "ap1").unwrap();
        assert_eq!(ap.floor, None);
        assert_eq!(ap.position, None);
        assert_eq!(ap.antenna_profile, None);
    }

    #[tokio::test]
    async fn floorplan_import_wall_override_and_rf_plan_apply() {
        let (mgr, _dir) = manager("rf");
        let store = mgr.store.clone();
        // Seed AP radio discovery so the planner reads htmode/country from the
        // resolved AP profile state, as it does on a live controller.
        store.set_local(
            StateKey::UserField { client: "ap:ap1".into(), field: "ap_info".into() },
            serde_json::json!({"radios":[{"phy":"phy0","band":"2g"},{"phy":"phy1","band":"5g"}]}),
            None,
        );
        mgr.reload_from_file("test").unwrap();
        let svg = r#"<svg width="20m" height="10m" viewBox="0 0 200 100"><rect x="10" y="10" width="80" height="40"/><line x1="100" y1="10" x2="100" y2="90"/></svg>"#;
        let body = serde_json::json!({"format":"svg","data":svg,"default_wall_profile":"wood_gypsum"}).to_string();
        let resp = route_ui(&UiBackend::Local { store: &store, config: &mgr }, "POST", "/v1/ui/floorplans/1/import", body.as_bytes()).await;
        let v = json(&resp);
        assert_eq!(v["scale_source"], "svg_units");
        let walls = v["floorplan"]["walls"].as_array().unwrap();
        assert!(!walls.is_empty());
        let wid = walls[0]["id"].as_str().unwrap().to_string();
        let upd = serde_json::json!({"profile":"concrete"}).to_string();
        let resp = route_ui(&UiBackend::Local { store: &store, config: &mgr }, "POST", &format!("/v1/ui/floorplans/1/walls/{wid}"), upd.as_bytes()).await;
        assert_eq!(json(&resp)["walls"][0]["profile"], "concrete");
        // Place AP from fleet fallback already at 2000,5000 mm; ensure gather sees it.
        store.set_local(
            StateKey::UserField { client: "ap:unplaced-ap".into(), field: "fleet".into() },
            serde_json::json!({"model": "test"}),
            None,
        );
        let resp = route_ui(&UiBackend::Local { store: &store, config: &mgr }, "GET", "/v1/ui/rf/aps", b"").await;
        let aps = json(&resp);
        assert!(aps["aps"].as_array().unwrap().iter().any(|a| a["ap"] == "ap1" && a["band"] == "5g"));
        assert!(aps["fleet_aps"].as_array().unwrap().iter().any(|a| a["name"] == "unplaced-ap"),
            "unplaced fleet APs must be offered for placement: {aps}");
        // The plan must read htmode/channel width from the AP profile state.
        assert_eq!(aps["aps"].as_array().unwrap().iter()
            .find(|a| a["ap"] == "ap1" && a["band"] == "5g").unwrap()["htmode"], "HE80");
        let plan_body = serde_json::json!({"step_m": 2.0, "allowed_channels": {"5g": [52]}}).to_string();
        let resp = route_ui(&UiBackend::Local { store: &store, config: &mgr }, "POST", "/v1/ui/rf/plan", plan_body.as_bytes()).await;
        let plan = json(&resp);
        assert_eq!(plan["requires_approval"], true);
        let mut edited = plan.clone();
        let ch5 = edited["changes"].as_array_mut().unwrap().iter_mut()
            .find(|c| c["ap"] == "ap1" && c["band"] == "5g").expect("plan must include ap1 5g change");
        assert_eq!(ch5["channel_width_mhz"], 80);
        assert_eq!(ch5["htmode"], "HE80");
        assert_eq!(ch5["recommended_channel"], 52);
        // Invalid manual edits are rejected by the backend.
        let mut bad = edited.clone();
        let bad_ch = bad["changes"].as_array_mut().unwrap().iter_mut()
            .find(|c| c["ap"] == "ap1" && c["band"] == "5g").unwrap();
        bad_ch["recommended_channel"] = serde_json::json!(999);
        let apply_body = serde_json::json!({"plan": bad, "approve": true}).to_string();
        let resp = route_ui(&UiBackend::Local { store: &store, config: &mgr }, "POST", "/v1/ui/rf/apply", apply_body.as_bytes()).await;
        assert!(String::from_utf8_lossy(&resp).contains("400"), "{}", String::from_utf8_lossy(&resp));
        // Applying without approval is rejected.
        let apply_body = serde_json::json!({"plan": edited, "approve": false}).to_string();
        let resp = route_ui(&UiBackend::Local { store: &store, config: &mgr }, "POST", "/v1/ui/rf/apply", apply_body.as_bytes()).await;
        assert!(String::from_utf8_lossy(&resp).contains("400"));
        // Manual edit of channel/TX power is written to the candidate config,
        // without committing.
        let ch5 = edited["changes"].as_array_mut().unwrap().iter_mut()
            .find(|c| c["ap"] == "ap1" && c["band"] == "5g").unwrap();
        ch5["recommended_channel"] = serde_json::json!(40);
        ch5["recommended_txpower_dbm"] = serde_json::json!(14.0);
        let apply_body = serde_json::json!({"plan": edited, "approve": true}).to_string();
        let resp = route_ui(&UiBackend::Local { store: &store, config: &mgr }, "POST", "/v1/ui/rf/apply", apply_body.as_bytes()).await;
        let applied = json(&resp);
        assert_eq!(applied["status"], "candidate_updated", "{applied}");
        let cand = mgr.candidate_text().unwrap();
        assert!(!cand.contains("auto-ap1-5g"), "{cand}");
        let cf = crate::fleet::parse_kdl(&cand).unwrap();
        let cap = cf.aps.iter().find(|a| a.name == "ap1").unwrap();
        let ov5 = cap.radio_overrides_5g.as_ref().expect("per-AP radio override");
        assert_eq!(ov5.channel, Some(40));
        assert_eq!(ov5.txpower, Some(14));
        assert!(!mgr.active_text().unwrap().contains("channel 40"), "apply must not commit");
        // Pending diff is available for review before a separate commit.
        let resp = route_ui(&UiBackend::Local { store: &store, config: &mgr }, "GET", "/v1/ui/config/diff", b"").await;
        let diff = json(&resp);
        assert!(diff["diff"].as_str().unwrap_or("").contains("channel 40"), "{diff}");
        let resp = route_ui(&UiBackend::Local { store: &store, config: &mgr }, "POST", "/v1/ui/config/commit", br#"{"confirm":false}"#).await;
        assert!(String::from_utf8_lossy(&resp).contains("400"));
        let resp = route_ui(&UiBackend::Local { store: &store, config: &mgr }, "POST", "/v1/ui/config/commit", br#"{"confirm":true,"comment":"edited RF plan"}"#).await;
        assert!(String::from_utf8_lossy(&resp).contains("200 OK"), "{}", String::from_utf8_lossy(&resp));
        assert!(mgr.active_text().unwrap().contains("channel 40"));
    }

    #[tokio::test]
    async fn ui_discard_route_clears_pending_candidate() {
        let (mgr, _dir) = manager("discard");
        let store = mgr.store.clone();
        let backend = UiBackend::Local { store: &store, config: &mgr };
        let resp = route_ui(
            &backend,
            "POST",
            "/v1/ui/config/set",
            br#"{"path":"ssid-profile.p.ssid","value":"pending"}"#,
        ).await;
        assert!(String::from_utf8_lossy(&resp).contains("200 OK"), "{}", String::from_utf8_lossy(&resp));
        let diff = json(&route_ui(&backend, "GET", "/v1/ui/config/diff", b"").await);
        assert!(diff["diff"].as_str().unwrap_or("").contains("pending"), "{diff}");
        let resp = route_ui(&backend, "POST", "/v1/ui/config/discard", b"{}").await;
        assert!(String::from_utf8_lossy(&resp).contains("200 OK"), "{}", String::from_utf8_lossy(&resp));
        assert_eq!(json(&resp)["status"], "discarded");
        assert!(mgr.candidate_text().is_none(), "discard must clear the candidate");
        let diff = json(&route_ui(&backend, "GET", "/v1/ui/config/diff", b"").await);
        assert_eq!(diff["diff"], "");
    }

    #[tokio::test]
    async fn ap_detail_route_explains_status() {
        let (mgr, _dir) = manager("apdetail");
        let store = mgr.store.clone();
        store.set_local(StateKey::UserField { client: "ap:ap1".into(), field: "endpoint".into() }, serde_json::json!("10.0.0.1"), None);
        store.set_local(StateKey::UserField { client: "ap:ap1".into(), field: "last_contact".into() }, serde_json::json!(now_ms()), None);
        store.set_local(StateKey::UserField { client: "ap:ap1".into(), field: "pair".into() }, serde_json::json!(["controller0","controller1"]), None);
        store.set_local(StateKey::UserField { client: "ap:ap1".into(), field: "bfd:controller0".into() }, serde_json::json!(true), None);
        store.set_local(StateKey::UserField { client: "ap:ap1".into(), field: "bfd:controller1".into() }, serde_json::json!(false), None);
        store.set_local(StateKey::UserField { client: "ap:ap1".into(), field: "ap_info".into() }, serde_json::json!({"model":"test","radios":[{"phy":"phy0","band":"2g"}]}), None);
        let resp = route_ui(&UiBackend::Local { store: &store, config: &mgr }, "GET", "/v1/ui/ap/ap1", b"").await;
        let v = json(&resp);
        assert_eq!(v["status"], "warning");
        assert!(v["status_reasons"].as_array().unwrap().iter().any(|r| r.as_str().unwrap_or("").contains("controller1")));
    }

    #[tokio::test]
    async fn sta_path_accepts_percent_encoded_mac() {
        let (mgr, _dir) = manager("sta");
        let store = mgr.store.clone();
        let mac = "02:00:00:00:00:12";
        store.set_local(
            StateKey::UserField { client: mac.into(), field: "ap".into() },
            serde_json::json!("ap1"), None,
        );
        let resp = route_ui(
            &UiBackend::Local { store: &store, config: &mgr },
            "GET", "/v1/ui/sta/02%3A00%3A00%3A00%3A00%3A12", b"",
        ).await;
        let v = json(&resp);
        assert_eq!(v["mac"], mac);
        assert_eq!(v["found"], true);
        assert!(v["telemetry_error"].as_str().is_none_or(|e| !e.contains("invalid MAC")));
    }

    #[tokio::test]
    async fn wall_profile_and_material_crud_validates() {
        let (mgr, _dir) = manager("crud");
        let store = mgr.store.clone();
        let resp = route_ui(&UiBackend::Local { store: &store, config: &mgr }, "POST", "/v1/ui/wall-profiles/custom", br#"{"description":"x","layers":[{"material":"brick","thickness_m":0.2}]}"#).await;
        assert!(String::from_utf8_lossy(&resp).contains("200"));
        let resp = route_ui(&UiBackend::Local { store: &store, config: &mgr }, "GET", "/v1/ui/wall-profiles", b"").await;
        assert!(json(&resp)["profiles"].as_array().unwrap().iter().any(|p| p["name"] == "custom"));
        let bad = br#"{"description":"x","layers":[{"material":"nope","thickness_m":0.2}]}"#;
        let resp = route_ui(&UiBackend::Local { store: &store, config: &mgr }, "POST", "/v1/ui/wall-profiles/bad", bad).await;
        assert!(String::from_utf8_lossy(&resp).contains("400"));
        let mat = br#"{"name":"Custom","refractive_index":2.0,"absorption_coefficient_np_per_m":10.0,"conductivity_s_per_m":0}"#;
        let resp = route_ui(&UiBackend::Local { store: &store, config: &mgr }, "POST", "/v1/ui/materials/custom_mat", mat).await;
        assert!(String::from_utf8_lossy(&resp).contains("200"));
    }
}
