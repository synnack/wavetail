//! Admin UI backend routes and embedded single-page dashboard.
//!
//! Routes are available without a client certificate so the browser UI can be
//! opened directly; admin-only configuration APIs still require a controller
//! certificate.

use crate::config::ConfigManager;
use crate::rf::{self, ApPlacement, ApRfInput, Floorplan, Material, Wall, WallProfile};
use crate::{now_ms, StateKey, StateStore};
use serde::Deserialize;
use std::collections::HashMap;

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

fn query_param(query: &str, key: &str) -> Option<String> {
    for part in query.split('&') {
        if let Some((k, v)) = part.split_once('=') {
            if k == key {
                return Some(v.replace("%3A", ":").replace("%3a", ":").to_string());
            }
        }
    }
    None
}

fn state_set(store: &StateStore, client: String, field: &str, value: serde_json::Value) {
    store.set_local(StateKey::UserField { client, field: field.into() }, value, None);
}

fn state_clear(store: &StateStore, client: String, field: &str) {
    store.set_local(
        StateKey::UserField { client, field: field.into() },
        serde_json::Value::Null,
        Some(now_ms()),
    );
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

fn floor_map(store: &StateStore) -> Vec<Floorplan> {
    rf::load_floorplans(store, now_ms())
}

fn find_floor(store: &StateStore, floor: &str) -> Result<Floorplan, String> {
    floor_map(store)
        .into_iter()
        .find(|f| f.floor == floor)
        .ok_or_else(|| format!("unknown floor '{floor}'"))
}

fn save_floor(store: &StateStore, fp: &Floorplan) -> Result<(), String> {
    rf::save_floorplan(store, fp)
}

#[derive(Debug, Default, Deserialize)]
struct FloorplanPatch {
    name: Option<String>,
    width_m: Option<f64>,
    height_m: Option<f64>,
    scale_m_per_unit: Option<f64>,
    scale_source: Option<String>,
    scale_confidence: Option<f64>,
    image_svg: Option<String>,
    default_wall_profile: Option<String>,
    default_wall_attenuation_db: Option<f64>,
    floor_attenuation_db: Option<f64>,
    z_m: Option<f64>,
    walls: Option<Vec<Wall>>,
    ap_placements: Option<Vec<ApPlacement>>,
}

#[derive(Debug, Deserialize)]
struct FloorplanImport {
    #[serde(default)]
    format: Option<String>,
    #[serde(default)]
    data: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    scale_m_per_unit: Option<f64>,
    #[serde(default)]
    width_m: Option<f64>,
    #[serde(default)]
    height_m: Option<f64>,
    #[serde(default)]
    default_wall_profile: Option<String>,
    #[serde(default)]
    default_wall_attenuation_db: Option<f64>,
    #[serde(default)]
    floor_attenuation_db: Option<f64>,
    #[serde(default)]
    z_m: Option<f64>,
    /// For JSON imports, walls may be supplied directly instead of `data`.
    #[serde(default)]
    walls: Option<Vec<Wall>>,
}

fn apply_patch(fp: &mut Floorplan, patch: FloorplanPatch) {
    if let Some(v) = patch.name { fp.name = v; }
    if let Some(v) = patch.width_m { fp.width_m = v; }
    if let Some(v) = patch.height_m { fp.height_m = v; }
    if let Some(v) = patch.scale_m_per_unit { fp.scale_m_per_unit = v; }
    if let Some(v) = patch.scale_source { fp.scale_source = v; }
    if let Some(v) = patch.scale_confidence { fp.scale_confidence = v; }
    if let Some(v) = patch.image_svg { fp.image_svg = Some(v); }
    if let Some(v) = patch.default_wall_profile { fp.default_wall_profile = Some(v); }
    if let Some(v) = patch.default_wall_attenuation_db { fp.default_wall_attenuation_db = v; }
    if let Some(v) = patch.floor_attenuation_db { fp.floor_attenuation_db = v; }
    if let Some(v) = patch.z_m { fp.z_m = Some(v); }
    if let Some(v) = patch.walls { fp.walls = v; }
    if let Some(v) = patch.ap_placements { fp.ap_placements = v; }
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
            if v.is_some() { name = v.clone(); }
        }
    }
    let v = match band {
        "2g" => &ap.radio_profile_2g,
        "5g" => &ap.radio_profile_5g,
        "6g" => &ap.radio_profile_6g,
        _ => &None,
    };
    if v.is_some() { name = v.clone(); }
    name
}

/// Build per-AP/per-band RF inputs from floorplan placements and live fleet
/// state. Fleet `floor`/`position` values are used as a fallback when an AP
/// has not been placed in the floorplan editor yet.
fn gather_ap_inputs(store: &StateStore, floors: &[Floorplan]) -> Vec<ApRfInput> {
    let snap = store.snapshot(now_ms());
    let mut fleet_aps: HashMap<String, serde_json::Value> = HashMap::new();
    let mut ap_profiles: HashMap<String, Vec<serde_json::Value>> = HashMap::new();
    for u in snap {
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
    let mut placements: HashMap<String, (String, ApPlacement)> = HashMap::new();
    for fp in floors {
        for p in &fp.ap_placements {
            placements.insert(p.ap.clone(), (fp.floor.clone(), p.clone()));
        }
    }
    // Fallback from fleet floor/position for APs without explicit placement.
    for (name, fv) in &fleet_aps {
        if placements.contains_key(name) { continue; }
        let floor = fv.get("floor").and_then(|v| v.as_str()).unwrap_or("").to_string();
        if floor.is_empty() { continue; }
        let pos = fv.get("position").and_then(|v| v.as_str()).unwrap_or("");
        let parts: Vec<&str> = pos.split(|c: char| c == ',' || c == ' ').filter(|s| !s.is_empty()).collect();
        let (x, y) = if parts.len() >= 2 {
            match (parts[0].parse::<f64>(), parts[1].parse::<f64>()) {
                (Ok(x), Ok(y)) => (x, y),
                _ => continue,
            }
        } else { continue };
        placements.insert(name.clone(), (floor, ApPlacement {
            ap: name.clone(), x, y,
            height_m: fv.get("height").and_then(|v| v.as_f64()).unwrap_or(3.0),
            facing_deg: fv.get("facing").and_then(|v| v.as_f64()),
            tx_power_dbm: None,
            antenna_gain_dbi: None,
        }));
    }
    let mut out = Vec::new();
    for (ap, (floor, p)) in placements {
        let profiles = ap_profiles.get(&ap).cloned().unwrap_or_default();
        let mut bands_seen = Vec::new();
        for pf in &profiles {
            let band = pf.get("band").and_then(|v| v.as_str()).unwrap_or("").to_string();
            if band.is_empty() || bands_seen.contains(&band) { continue; }
            bands_seen.push(band.clone());
            let channel = pf.get("channel").and_then(|v| v.as_u64()).map(|v| v as u32);
            let txpower = p.tx_power_dbm.or_else(|| pf.get("txpower").and_then(|v| v.as_i64()).map(|v| v as f64)).unwrap_or(20.0);
            let gain = p.antenna_gain_dbi.unwrap_or(3.0);
            let htmode = pf.get("htmode").and_then(|v| v.as_str()).map(String::from);
            out.push(ApRfInput {
                ap: ap.clone(), floor: floor.clone(), x: p.x, y: p.y,
                height_m: p.height_m, facing_deg: p.facing_deg,
                tx_power_dbm: txpower, antenna_gain_dbi: gain,
                band, channel, htmode,
            });
        }
        if bands_seen.is_empty() {
            for band in ["2g", "5g"] {
                out.push(ApRfInput {
                    ap: ap.clone(), floor: floor.clone(), x: p.x, y: p.y,
                    height_m: p.height_m, facing_deg: p.facing_deg,
                    tx_power_dbm: p.tx_power_dbm.unwrap_or(20.0),
                    antenna_gain_dbi: p.antenna_gain_dbi.unwrap_or(3.0),
                    band: band.to_string(), channel: None, htmode: None,
                });
            }
        }
    }
    out.sort_by(|a, b| a.ap.cmp(&b.ap).then(a.band.cmp(&b.band)));
    out
}

fn apply_plan_to_candidate(cfg: &ConfigManager, plan: &rf::RfPlan, actor: &str, commit: bool) -> Result<serde_json::Value, String> {
    let previous = cfg.candidate_text();
    let text = previous.clone().or_else(|| cfg.active_text()).ok_or("no active or candidate configuration")?;
    let fleet = crate::fleet::parse_kdl(&text).map_err(|e| format!("active config parse: {e}"))?;
    // Validate all changes before mutating the candidate.
    for ch in &plan.changes {
        let Some(ap) = fleet.aps.iter().find(|a| a.name == ch.ap) else {
            return Err(format!("AP '{}' not found in configuration", ch.ap));
        };
        if radio_profile_for_band(&fleet, ap, &ch.band).is_none() {
            return Err(format!("AP '{}' radio '{}' has no radio-profile", ch.ap, ch.band));
        }
    }
    let result = (|| -> Result<serde_json::Value, String> {
        for ch in &plan.changes {
            let ap = fleet.aps.iter().find(|a| a.name == ch.ap).unwrap();
            let old_name = radio_profile_for_band(&fleet, ap, &ch.band).unwrap();
            let old = fleet.radio_profiles.get(&old_name).cloned().ok_or("missing old radio-profile")?;
            let new_name = format!("auto-{}-{}", ch.ap, ch.band);
            let base = format!("radio-profile.{new_name}");
            if let Some(hm) = &old.htmode { cfg.set_path(&format!("{base}.htmode"), hm)?; }
            if let Some(t) = old.txpower { cfg.set_path(&format!("{base}.txpower"), &t.to_string())?; }
            if let Some(c) = old.channel { cfg.set_path(&format!("{base}.channel"), &c.to_string())?; }
            if let Some(r) = old.min_rate { cfg.set_path(&format!("{base}.min-rate"), &r.to_string())?; }
            if let Some(r) = old.basic_rate { cfg.set_path(&format!("{base}.basic-rate"), &r.to_string())?; }
            if let Some(w) = old.channel_width { cfg.set_path(&format!("{base}.channel-width"), &w.to_string())?; }
            if let Some(v) = old.ofdma { cfg.set_path(&format!("{base}.ofdma"), if v { "true" } else { "false" })?; }
            if let Some(v) = old.mu_mimo { cfg.set_path(&format!("{base}.mu-mimo"), if v { "true" } else { "false" })?; }
            if let Some(v) = old.airtime_fairness { cfg.set_path(&format!("{base}.airtime-fairness"), if v { "true" } else { "false" })?; }
            if let Some(v) = old.beacon_interval { cfg.set_path(&format!("{base}.beacon-interval"), &v.to_string())?; }
            if let Some(v) = old.dtim_period { cfg.set_path(&format!("{base}.dtim-period"), &v.to_string())?; }
            cfg.set_path(&format!("{base}.channel"), &ch.recommended_channel.to_string())?;
            let tx = ch.recommended_txpower_dbm.round() as i32;
            cfg.set_path(&format!("{base}.txpower"), &tx.to_string())?;
            cfg.set_path(&format!("ap.{}.radio.{}.radio-profile", ch.ap, ch.band), &new_name)?;
        }
        let check = cfg.check_candidate()?;
        let _ = check;
        if commit {
            let outcome = cfg.commit(actor, Some("RF floorplan plan applied"), None)?;
            Ok(serde_json::json!({
                "status": "committed",
                "changes": plan.changes.len(),
                "outcome": outcome,
                "diff": cfg.compare().unwrap_or_default(),
            }))
        } else {
            Ok(serde_json::json!({
                "status": "candidate_updated",
                "changes": plan.changes.len(),
                "diff": cfg.compare().unwrap_or_default(),
            }))
        }
    })();
    if result.is_err() {
        if let Some(prev) = previous {
            let _ = cfg.load_override(&prev);
        } else {
            cfg.discard();
        }
    }
    result
}

pub async fn route_ui(
    store: &StateStore,
    cfg: &ConfigManager,
    method: &str,
    path: &str,
    body: &[u8],
    is_admin: bool,
) -> Vec<u8> {
    let _ = is_admin;
    let (path_only, query) = split_path_query(path);
    if method == "GET" && (path_only == "/ui" || path_only == "/ui/") {
        return html_resp(UI_HTML);
    }
    let segs: Vec<&str> = path_only.trim_matches('/').split('/').collect();
    // /v1/ui/...
    if segs.len() < 3 || segs[0] != "v1" || segs[1] != "ui" {
        return err_resp("404 Not Found", "unknown ui route");
    }
    let tail = &segs[2..];
    match (method, tail) {
        ("GET", ["overview"]) => json_resp("200 OK", &serde_json::to_value(crate::telemetry::overview(store, now_ms())).unwrap_or_default()),
        ("GET", ["dashboard"]) => {
            let range = query_param(query, "range").and_then(|v| v.parse::<u64>().ok()).unwrap_or(3600);
            let data = crate::telemetry::dashboard(store, now_ms(), range).await;
            json_resp("200 OK", &serde_json::to_value(data).unwrap_or_default())
        }
        ("GET", ["sta", mac]) => {
            if !valid_name(mac) { return err_resp("400 Bad Request", "invalid mac"); }
            let range = query_param(query, "range").and_then(|v| v.parse::<u64>().ok()).unwrap_or(900);
            let limit = query_param(query, "limit").and_then(|v| v.parse::<u64>().ok()).unwrap_or(2000);
            let detail = crate::telemetry::sta_detail(store, mac, range, limit).await;
            json_resp("200 OK", &serde_json::to_value(detail).unwrap_or_default())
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
            mat.id = id.to_string();
            if let Err(e) = rf::validate_material(&mat) { return err_resp("400 Bad Request", e); }
            state_set(store, format!("material:{id}"), "config", serde_json::to_value(&mat).unwrap_or_default());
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
            prof.name = name.to_string();
            let mats = material_map(store);
            if let Err(e) = rf::validate_profile(&prof, &mats) { return err_resp("400 Bad Request", e); }
            state_set(store, format!("wallprofile:{name}"), "config", serde_json::to_value(&prof).unwrap_or_default());
            json_resp("200 OK", &serde_json::json!({"profile": prof}))
        }
        ("DELETE", ["wall-profiles", name]) => {
            if !valid_name(name) { return err_resp("400 Bad Request", "invalid profile name"); }
            state_clear(store, format!("wallprofile:{name}"), "config");
            json_resp("200 OK", &serde_json::json!({"ok": true, "reset": true}))
        }
        ("GET", ["floorplans"]) => {
            let floors = floor_map(store);
            json_resp("200 OK", &serde_json::json!({"floorplans": floors}))
        }
        ("GET", ["floorplans", floor]) => {
            if !valid_name(floor) { return err_resp("400 Bad Request", "invalid floor"); }
            match find_floor(store, floor) {
                Ok(fp) => json_resp("200 OK", &serde_json::to_value(fp).unwrap_or_default()),
                Err(e) => err_resp("404 Not Found", e),
            }
        }
        ("POST", ["floorplans", floor]) => {
            if !valid_name(floor) { return err_resp("400 Bad Request", "invalid floor"); }
            let patch: FloorplanPatch = match parse_json(body) {
                Ok(p) => p, Err(e) => return err_resp("400 Bad Request", e),
            };
            let mut fp = match find_floor(store, floor) {
                Ok(existing) => existing,
                Err(_) => {
                    let Some(w) = patch.width_m else { return err_resp("400 Bad Request", "width_m required for new floorplan"); };
                    let Some(h) = patch.height_m else { return err_resp("400 Bad Request", "height_m required for new floorplan"); };
                    Floorplan {
                        floor: floor.to_string(), name: patch.name.clone().unwrap_or_else(|| floor.to_string()),
                        width_m: w, height_m: h, image_svg: None,
                        scale_m_per_unit: patch.scale_m_per_unit.unwrap_or(1.0),
                        scale_source: patch.scale_source.clone().unwrap_or_else(|| "explicit".into()),
                        scale_confidence: patch.scale_confidence.unwrap_or(1.0),
                        walls: Vec::new(), ap_placements: Vec::new(),
                        default_wall_profile: patch.default_wall_profile.clone(),
                        default_wall_attenuation_db: patch.default_wall_attenuation_db.unwrap_or(6.0),
                        floor_attenuation_db: patch.floor_attenuation_db.unwrap_or(12.0),
                        z_m: patch.z_m,
                    }
                }
            };
            apply_patch(&mut fp, patch);
            if let Err(e) = save_floor(store, &fp) { return err_resp("400 Bad Request", e); }
            json_resp("200 OK", &serde_json::to_value(fp).unwrap_or_default())
        }
        ("POST", ["floorplans", floor, "import"]) => {
            if !valid_name(floor) { return err_resp("400 Bad Request", "invalid floor"); }
            let req: FloorplanImport = match parse_json(body) {
                Ok(r) => r, Err(e) => return err_resp("400 Bad Request", e),
            };
            let format = req.format.clone().unwrap_or_else(|| {
                if req.data.as_deref().map(|d| d.contains("<svg")).unwrap_or(false) { "svg".into() } else { "json".into() }
            });
            let mut fp = find_floor(store, floor).ok();
            if format == "svg" {
                let data = req.data.as_deref().unwrap_or("");
                if data.len() > 3_000_000 { return err_resp("400 Bad Request", "SVG too large"); }
                let tr = match rf::trace_svg(data, req.scale_m_per_unit, req.width_m, req.height_m) {
                    Ok(t) => t, Err(e) => return err_resp("400 Bad Request", e),
                };
                let scale_source = tr.scale_source.clone();
                let scale_confidence = tr.scale_confidence;
                let warnings = tr.warnings.clone();
                let mut new_fp = Floorplan {
                    floor: floor.to_string(),
                    name: req.name.clone().or_else(|| fp.as_ref().map(|f| f.name.clone())).unwrap_or_else(|| floor.to_string()),
                    width_m: tr.width_m, height_m: tr.height_m,
                    image_svg: Some(data.to_string()),
                    scale_m_per_unit: tr.scale_m_per_unit,
                    scale_source: tr.scale_source,
                    scale_confidence: tr.scale_confidence,
                    walls: tr.walls,
                    ap_placements: fp.as_ref().map(|f| f.ap_placements.clone()).unwrap_or_default(),
                    default_wall_profile: req.default_wall_profile.clone().or_else(|| fp.as_ref().and_then(|f| f.default_wall_profile.clone())),
                    default_wall_attenuation_db: req.default_wall_attenuation_db.unwrap_or_else(|| fp.as_ref().map(|f| f.default_wall_attenuation_db).unwrap_or(6.0)),
                    floor_attenuation_db: req.floor_attenuation_db.unwrap_or_else(|| fp.as_ref().map(|f| f.floor_attenuation_db).unwrap_or(12.0)),
                    z_m: req.z_m.or_else(|| fp.as_ref().and_then(|f| f.z_m)),
                };
                if let Some(existing) = fp.as_ref() {
                    new_fp.ap_placements = existing.ap_placements.clone();
                }
                if let Err(e) = save_floor(store, &new_fp) { return err_resp("400 Bad Request", e); }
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
                p.floor = floor.to_string();
                p
            } else if let Some(walls) = req.walls {
                let mut p = fp.unwrap_or(Floorplan {
                    floor: floor.to_string(), name: req.name.clone().unwrap_or_else(|| floor.to_string()),
                    width_m: req.width_m.unwrap_or(10.0), height_m: req.height_m.unwrap_or(10.0),
                    image_svg: None, scale_m_per_unit: req.scale_m_per_unit.unwrap_or(1.0),
                    scale_source: "explicit".into(), scale_confidence: 1.0,
                    walls: Vec::new(), ap_placements: Vec::new(),
                    default_wall_profile: None, default_wall_attenuation_db: 6.0,
                    floor_attenuation_db: 12.0, z_m: None,
                });
                p.walls = walls;
                p
            } else {
                return err_resp("400 Bad Request", "import requires SVG data or JSON walls");
            };
            if let Some(n) = req.name { new_fp.name = n; }
            if let Some(v) = req.default_wall_profile { new_fp.default_wall_profile = Some(v); }
            if let Some(v) = req.default_wall_attenuation_db { new_fp.default_wall_attenuation_db = v; }
            if let Some(v) = req.floor_attenuation_db { new_fp.floor_attenuation_db = v; }
            if let Some(v) = req.z_m { new_fp.z_m = Some(v); }
            if let Err(e) = save_floor(store, &new_fp) { return err_resp("400 Bad Request", e); }
            json_resp("200 OK", &serde_json::to_value(new_fp).unwrap_or_default())
        }
        ("POST", ["floorplans", floor, "walls"]) => {
            if !valid_name(floor) { return err_resp("400 Bad Request", "invalid floor"); }
            let mut wall: Wall = match parse_json(body) { Ok(w) => w, Err(e) => return err_resp("400 Bad Request", e) };
            let mut fp = match find_floor(store, floor) { Ok(f) => f, Err(e) => return err_resp("404 Not Found", e) };
            if wall.id.trim().is_empty() {
                wall.id = format!("w{}", fp.walls.iter().filter_map(|w| w.id.strip_prefix('w').and_then(|s| s.parse::<u32>().ok())).max().unwrap_or(0) + 1);
            }
            if let Some(existing) = fp.walls.iter_mut().find(|w| w.id == wall.id) {
                *existing = wall.clone();
            } else {
                fp.walls.push(wall.clone());
            }
            if let Err(e) = save_floor(store, &fp) { return err_resp("400 Bad Request", e); }
            json_resp("200 OK", &serde_json::json!({"wall": wall, "floorplan": fp}))
        }
        ("POST", ["floorplans", floor, "walls", id]) | ("PUT", ["floorplans", floor, "walls", id]) => {
            if !valid_name(floor) || !valid_name(id) { return err_resp("400 Bad Request", "invalid id"); }
            let patch: serde_json::Value = match parse_json(body) { Ok(v) => v, Err(e) => return err_resp("400 Bad Request", e) };
            let mut fp = match find_floor(store, floor) { Ok(f) => f, Err(e) => return err_resp("404 Not Found", e) };
            let Some(wall) = fp.walls.iter_mut().find(|w| w.id == *id) else { return err_resp("404 Not Found", "wall not found"); };
            if let Some(profile) = patch.get("profile") {
                if profile.is_null() { wall.profile = None; } else if let Some(s) = profile.as_str() { wall.profile = Some(s.to_string()); }
            }
            if let Some(att) = patch.get("attenuation_db") {
                if att.is_null() { wall.attenuation_db = None; } else if let Some(v) = att.as_f64() { wall.attenuation_db = Some(v); }
            }
            if let Some(start) = patch.get("start") { if let Ok(v) = serde_json::from_value(start.clone()) { wall.start = v; } }
            if let Some(end) = patch.get("end") { if let Ok(v) = serde_json::from_value(end.clone()) { wall.end = v; } }
            if let Err(e) = save_floor(store, &fp) { return err_resp("400 Bad Request", e); }
            json_resp("200 OK", &serde_json::to_value(fp).unwrap_or_default())
        }
        ("DELETE", ["floorplans", floor, "walls", id]) => {
            if !valid_name(floor) || !valid_name(id) { return err_resp("400 Bad Request", "invalid id"); }
            let mut fp = match find_floor(store, floor) { Ok(f) => f, Err(e) => return err_resp("404 Not Found", e) };
            let before = fp.walls.len();
            fp.walls.retain(|w| w.id != *id);
            if fp.walls.len() == before { return err_resp("404 Not Found", "wall not found"); }
            if let Err(e) = save_floor(store, &fp) { return err_resp("400 Bad Request", e); }
            json_resp("200 OK", &serde_json::to_value(fp).unwrap_or_default())
        }
        ("POST", ["floorplans", floor, "aps", ap]) => {
            if !valid_name(floor) || !valid_name(ap) { return err_resp("400 Bad Request", "invalid id"); }
            let mut placement: ApPlacement = match parse_json(body) { Ok(p) => p, Err(e) => return err_resp("400 Bad Request", e) };
            placement.ap = ap.to_string();
            let mut fp = match find_floor(store, floor) { Ok(f) => f, Err(e) => return err_resp("404 Not Found", e) };
            if let Some(existing) = fp.ap_placements.iter_mut().find(|p| p.ap == *ap) {
                *existing = placement.clone();
            } else {
                fp.ap_placements.push(placement.clone());
            }
            if let Err(e) = save_floor(store, &fp) { return err_resp("400 Bad Request", e); }
            json_resp("200 OK", &serde_json::json!({"placement": placement, "floorplan": fp}))
        }
        ("DELETE", ["floorplans", floor, "aps", ap]) => {
            if !valid_name(floor) || !valid_name(ap) { return err_resp("400 Bad Request", "invalid id"); }
            let mut fp = match find_floor(store, floor) { Ok(f) => f, Err(e) => return err_resp("404 Not Found", e) };
            fp.ap_placements.retain(|p| p.ap != *ap);
            if let Err(e) = save_floor(store, &fp) { return err_resp("400 Bad Request", e); }
            json_resp("200 OK", &serde_json::to_value(fp).unwrap_or_default())
        }
        ("GET", ["rf", "aps"]) => {
            let floors = floor_map(store);
            let aps = gather_ap_inputs(store, &floors);
            json_resp("200 OK", &serde_json::json!({"aps": aps}))
        }
        ("POST", ["rf", "simulate"]) => {
            #[derive(Deserialize)]
            struct SimReq { floor: String, band: String, #[serde(default)] step_m: Option<f64>, #[serde(default)] threshold_dbm: Option<f64> }
            let req: SimReq = match parse_json(body) { Ok(r) => r, Err(e) => return err_resp("400 Bad Request", e) };
            let floors = floor_map(store);
            let profiles = profile_map(store);
            let mats = material_map(store);
            let aps = gather_ap_inputs(store, &floors);
            match rf::simulate(&req.floor, &req.band, req.step_m.unwrap_or(2.0), &floors, &profiles, &mats, &aps, req.threshold_dbm.unwrap_or(-67.0)) {
                Ok(sim) => json_resp("200 OK", &serde_json::to_value(sim).unwrap_or_default()),
                Err(e) => err_resp("400 Bad Request", e),
            }
        }
        ("POST", ["rf", "plan"]) => {
            #[derive(Deserialize)]
            struct PlanReq { #[serde(default)] step_m: Option<f64>, #[serde(default)] threshold_dbm: Option<f64> }
            let req: PlanReq = if body.is_empty() { PlanReq { step_m: None, threshold_dbm: None } } else { match parse_json(body) { Ok(r) => r, Err(e) => return err_resp("400 Bad Request", e) } };
            let floors = floor_map(store);
            let profiles = profile_map(store);
            let mats = material_map(store);
            let aps = gather_ap_inputs(store, &floors);
            match rf::plan_channels_and_power(&floors, &profiles, &mats, &aps, req.step_m.unwrap_or(2.0), req.threshold_dbm.unwrap_or(-67.0)) {
                Ok(plan) => json_resp("200 OK", &serde_json::to_value(plan).unwrap_or_default()),
                Err(e) => err_resp("400 Bad Request", e),
            }
        }
        ("POST", ["rf", "apply"]) => {
            #[derive(Deserialize)]
            struct ApplyReq { plan: rf::RfPlan, #[serde(default)] approve: bool, #[serde(default)] commit: bool, #[serde(default)] actor: Option<String> }
            let req: ApplyReq = match parse_json(body) { Ok(r) => r, Err(e) => return err_resp("400 Bad Request", e) };
            if !req.approve { return err_resp("400 Bad Request", "explicit approve=true required"); }
            match apply_plan_to_candidate(cfg, &req.plan, req.actor.as_deref().unwrap_or("ui"), req.commit) {
                Ok(v) => json_resp("200 OK", &v),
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
        ofdma #true
        mu-mimo #true
        airtime-fairness #true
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
    position "2,5"
    height 3
    facing 90
}
"#;

    fn manager(tag: &str) -> (Arc<ConfigManager>, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!("wifictl-ui-{tag}-{}", std::process::id()));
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
    async fn ui_works_without_client_certificate_and_serves_dashboard() {
        let (mgr, _dir) = manager("auth");
        let store = Arc::new(StateStore::new("controller0"));
        let overview = route_ui(&store, &mgr, "GET", "/v1/ui/overview", b"", false).await;
        assert!(String::from_utf8_lossy(&overview).contains("200 OK"));
        let dashboard = route_ui(&store, &mgr, "GET", "/v1/ui/dashboard", b"", false).await;
        let dv = json(&dashboard);
        assert!(dv.get("clients_by_band").is_some());
        assert!(dv.get("top_channels_by_airtime").is_some());
        let page = route_ui(&store, &mgr, "GET", "/ui", b"", false).await;
        let text = String::from_utf8_lossy(&page);
        assert!(text.contains("text/html"));
        assert!(text.contains("Overview"));
        assert!(text.contains("Floorplan"));
        let page_admin = route_ui(&store, &mgr, "GET", "/ui", b"", true).await;
        assert!(String::from_utf8_lossy(&page_admin).contains("200 OK"));
    }

    #[tokio::test]
    async fn floorplan_import_wall_override_and_rf_plan_apply() {
        let (mgr, _dir) = manager("rf");
        let store = mgr.store.clone();
        let svg = r#"<svg width="20m" height="10m" viewBox="0 0 200 100"><rect x="10" y="10" width="80" height="40"/><line x1="100" y1="10" x2="100" y2="90"/></svg>"#;
        let body = serde_json::json!({"format":"svg","data":svg,"default_wall_profile":"wood_gypsum"}).to_string();
        let resp = route_ui(&store, &mgr, "POST", "/v1/ui/floorplans/1/import", body.as_bytes(), true).await;
        let v = json(&resp);
        assert_eq!(v["scale_source"], "svg_units");
        let walls = v["floorplan"]["walls"].as_array().unwrap();
        assert!(!walls.is_empty());
        let wid = walls[0]["id"].as_str().unwrap().to_string();
        let upd = serde_json::json!({"profile":"concrete"}).to_string();
        let resp = route_ui(&store, &mgr, "POST", &format!("/v1/ui/floorplans/1/walls/{wid}"), upd.as_bytes(), true).await;
        assert_eq!(json(&resp)["walls"][0]["profile"], "concrete");
        // Place AP from fleet fallback already at 2,5; ensure gather sees it.
        let resp = route_ui(&store, &mgr, "GET", "/v1/ui/rf/aps", b"", true).await;
        let aps = json(&resp);
        assert!(aps["aps"].as_array().unwrap().iter().any(|a| a["ap"] == "ap1" && a["band"] == "5g"));
        let plan_body = serde_json::json!({"step_m": 2.0}).to_string();
        let resp = route_ui(&store, &mgr, "POST", "/v1/ui/rf/plan", plan_body.as_bytes(), true).await;
        let plan = json(&resp);
        assert_eq!(plan["requires_approval"], true);
        // Applying without approval is rejected.
        let apply_body = serde_json::json!({"plan": plan, "approve": false}).to_string();
        let resp = route_ui(&store, &mgr, "POST", "/v1/ui/rf/apply", apply_body.as_bytes(), true).await;
        assert!(String::from_utf8_lossy(&resp).contains("400"));
        let apply_body = serde_json::json!({"plan": plan, "approve": true, "commit": false}).to_string();
        let resp = route_ui(&store, &mgr, "POST", "/v1/ui/rf/apply", apply_body.as_bytes(), true).await;
        let applied = json(&resp);
        assert_eq!(applied["status"], "candidate_updated", "{applied}");
        assert!(mgr.candidate_text().unwrap().contains("auto-ap1-5g"));
    }

    #[tokio::test]
    async fn wall_profile_and_material_crud_validates() {
        let (mgr, _dir) = manager("crud");
        let store = mgr.store.clone();
        let resp = route_ui(&store, &mgr, "POST", "/v1/ui/wall-profiles/custom", br#"{"description":"x","layers":[{"material":"brick","thickness_m":0.2}]}"#, true).await;
        assert!(String::from_utf8_lossy(&resp).contains("200"));
        let resp = route_ui(&store, &mgr, "GET", "/v1/ui/wall-profiles", b"", true).await;
        assert!(json(&resp)["profiles"].as_array().unwrap().iter().any(|p| p["name"] == "custom"));
        let bad = br#"{"description":"x","layers":[{"material":"nope","thickness_m":0.2}]}"#;
        let resp = route_ui(&store, &mgr, "POST", "/v1/ui/wall-profiles/bad", bad, true).await;
        assert!(String::from_utf8_lossy(&resp).contains("400"));
        let mat = br#"{"name":"Custom","refractive_index":2.0,"absorption_coefficient_np_per_m":10.0,"conductivity_s_per_m":0}"#;
        let resp = route_ui(&store, &mgr, "POST", "/v1/ui/materials/custom_mat", mat, true).await;
        assert!(String::from_utf8_lossy(&resp).contains("200"));
    }
}
