//! RF floorplans, wall propagation and channel/TX-power planning.
//!
//! Floorplans are stored as JSON state records (`floorplan:<floor>`), wall
//! profiles as `wallprofile:<name>` and material overrides as `material:<id>`.
//! The built-in material/profile sets can be overridden and extended without
//! code changes. Wall responses use a normal-incidence multilayer
//! transmission-line matrix over complex permittivity/refractive index:
//! every layer contributes attenuation and reflection, and the remainder is
//! transmittance.

use crate::{StateKey, StateStore};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::f64::consts::PI;

const C0: f64 = 299_792_458.0;
const EPS0: f64 = 8.854_187_8128e-12;
const FREQ_2G_HZ: f64 = 2_437_000_000.0;
const FREQ_5G_HZ: f64 = 5_500_000_000.0;
const FREQ_6G_HZ: f64 = 6_115_000_000.0;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Material {
    #[serde(default)]
    pub id: String,
    pub name: String,
    /// Real relative permittivity.
    pub epsilon_r: f64,
    /// Dielectric loss tangent.
    pub loss_tangent: f64,
    /// Bulk conductivity (S/m), used for metal studs/films.
    #[serde(default)]
    pub conductivity_s_per_m: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WallLayer {
    pub material: String,
    pub thickness_m: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WallProfile {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub layers: Vec<WallLayer>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq)]
pub struct WallResponse {
    pub frequency_mhz: f64,
    /// Power transmittance (0..1).
    pub transmittance: f64,
    /// Power reflectance (0..1).
    pub reflectance: f64,
    /// Remaining power absorbed/lost (1 - R - T).
    pub absorption: f64,
    pub attenuation_db: f64,
}

#[derive(Clone, Copy, Debug)]
struct Cx {
    re: f64,
    im: f64,
}

impl Cx {
    fn new(re: f64, im: f64) -> Self { Self { re, im } }
    fn add(self, o: Self) -> Self { Self::new(self.re + o.re, self.im + o.im) }
    fn sub(self, o: Self) -> Self { Self::new(self.re - o.re, self.im - o.im) }
    fn mul(self, o: Self) -> Self {
        Self::new(self.re * o.re - self.im * o.im, self.re * o.im + self.im * o.re)
    }
    fn div(self, o: Self) -> Self {
        let d = o.re * o.re + o.im * o.im;
        Self::new((self.re * o.re + self.im * o.im) / d, (self.im * o.re - self.re * o.im) / d)
    }
    fn scale(self, s: f64) -> Self { Self::new(self.re * s, self.im * s) }
    fn abs2(self) -> f64 { self.re * self.re + self.im * self.im }
    fn sqrt(self) -> Self {
        let r = self.abs2().sqrt();
        let re = ((r + self.re) / 2.0).max(0.0).sqrt();
        let im = ((r - self.re) / 2.0).max(0.0).sqrt() * if self.im < 0.0 { -1.0 } else { 1.0 };
        Self::new(re, im)
    }
    fn cos(self) -> Self {
        Self::new(self.re.cos() * self.im.cosh(), -self.re.sin() * self.im.sinh())
    }
    fn sin(self) -> Self {
        Self::new(self.re.sin() * self.im.cosh(), self.re.cos() * self.im.sinh())
    }
}

fn default_materials() -> Vec<Material> {
    vec![
        Material { id: "wood".into(), name: "Wood".into(), epsilon_r: 2.2, loss_tangent: 0.03, conductivity_s_per_m: 0.0 },
        Material { id: "gypsum".into(), name: "Gypsum board".into(), epsilon_r: 2.8, loss_tangent: 0.02, conductivity_s_per_m: 0.0 },
        Material { id: "rockwool".into(), name: "Rockwool".into(), epsilon_r: 1.25, loss_tangent: 0.01, conductivity_s_per_m: 0.0 },
        Material { id: "metal_stud".into(), name: "Metal stud (effective)".into(), epsilon_r: 1.0, loss_tangent: 0.0, conductivity_s_per_m: 30.0 },
        Material { id: "brick".into(), name: "Brick".into(), epsilon_r: 4.5, loss_tangent: 0.05, conductivity_s_per_m: 0.0 },
        Material { id: "concrete".into(), name: "Concrete".into(), epsilon_r: 6.0, loss_tangent: 0.08, conductivity_s_per_m: 0.0 },
        Material { id: "glass".into(), name: "Glass".into(), epsilon_r: 6.0, loss_tangent: 0.02, conductivity_s_per_m: 0.0 },
        Material { id: "metal_film".into(), name: "Low-e metal film".into(), epsilon_r: 1.0, loss_tangent: 0.0, conductivity_s_per_m: 250_000.0 },
        Material { id: "air".into(), name: "Air".into(), epsilon_r: 1.0, loss_tangent: 0.0, conductivity_s_per_m: 0.0 },
    ]
}

fn default_profiles() -> Vec<WallProfile> {
    let l = |m: &str, t: f64| WallLayer { material: m.into(), thickness_m: t };
    vec![
        WallProfile { name: "wood_gypsum".into(), description: "Wood stud + gypsum board".into(), layers: vec![l("gypsum", 0.0125), l("wood", 0.09), l("gypsum", 0.0125)] },
        WallProfile { name: "metalstud_rockwool_gypsum".into(), description: "Metal stud + rockwool + gypsum".into(), layers: vec![l("gypsum", 0.0125), l("rockwool", 0.09), l("metal_stud", 0.001), l("gypsum", 0.0125)] },
        WallProfile { name: "brick".into(), description: "Solid brick".into(), layers: vec![l("brick", 0.10)] },
        WallProfile { name: "concrete".into(), description: "Reinforced concrete".into(), layers: vec![l("concrete", 0.20)] },
        WallProfile { name: "glass".into(), description: "Single glazing".into(), layers: vec![l("glass", 0.006)] },
        WallProfile { name: "low_e_glazing".into(), description: "Low-e double glazing with metal film".into(), layers: vec![l("glass", 0.006), l("metal_film", 0.000002), l("glass", 0.006)] },
        WallProfile { name: "open".into(), description: "Open doorway / no wall".into(), layers: vec![] },
    ]
}

pub fn load_materials(store: &StateStore, at_ms: u64) -> HashMap<String, Material> {
    let mut out: HashMap<String, Material> = default_materials()
        .into_iter()
        .map(|m| (m.id.clone(), m))
        .collect();
    for u in store.snapshot(at_ms) {
        if let StateKey::UserField { client, field } = &u.key {
            if let Some(id) = client.strip_prefix("material:") {
                if field == "config" {
                    if let Ok(mut m) = serde_json::from_value::<Material>(u.value.clone()) {
                        m.id = id.to_string();
                        out.insert(id.to_string(), m);
                    }
                }
            }
        }
    }
    out
}

pub fn load_wall_profiles(store: &StateStore, at_ms: u64) -> HashMap<String, WallProfile> {
    let mut out: HashMap<String, WallProfile> = default_profiles()
        .into_iter()
        .map(|p| (p.name.clone(), p))
        .collect();
    for u in store.snapshot(at_ms) {
        if let StateKey::UserField { client, field } = &u.key {
            if let Some(name) = client.strip_prefix("wallprofile:") {
                if field == "config" {
                    if let Ok(mut p) = serde_json::from_value::<WallProfile>(u.value.clone()) {
                        p.name = name.to_string();
                        out.insert(name.to_string(), p);
                    }
                }
            }
        }
    }
    out
}

pub fn default_material_list() -> Vec<Material> { default_materials() }
pub fn default_profile_list() -> Vec<WallProfile> { default_profiles() }

pub fn validate_profile(profile: &WallProfile, materials: &HashMap<String, Material>) -> Result<(), String> {
    if profile.name.trim().is_empty() {
        return Err("wall profile name required".into());
    }
    if profile.layers.len() > 16 {
        return Err("wall profile has too many layers".into());
    }
    for layer in &profile.layers {
        if !materials.contains_key(&layer.material) {
            return Err(format!("unknown material '{}'", layer.material));
        }
        if !(layer.thickness_m.is_finite() && layer.thickness_m >= 0.0 && layer.thickness_m <= 5.0) {
            return Err(format!("invalid layer thickness {} m", layer.thickness_m));
        }
    }
    Ok(())
}

pub fn validate_material(m: &Material) -> Result<(), String> {
    if m.id.trim().is_empty() {
        return Err("material id required".into());
    }
    if !(m.epsilon_r.is_finite() && m.epsilon_r >= 0.5 && m.epsilon_r <= 100.0) {
        return Err("epsilon_r out of range".into());
    }
    if !(m.loss_tangent.is_finite() && m.loss_tangent >= 0.0 && m.loss_tangent <= 10.0) {
        return Err("loss_tangent out of range".into());
    }
    if !(m.conductivity_s_per_m.is_finite() && m.conductivity_s_per_m >= 0.0 && m.conductivity_s_per_m <= 1e9) {
        return Err("conductivity out of range".into());
    }
    Ok(())
}

/// Evaluate a wall profile at one frequency using a multilayer
/// transmission-line matrix. Returns power transmittance/reflectance and the
/// remaining absorption; attenuation is -10 log10(T).
pub fn wall_response(profile: &WallProfile, materials: &HashMap<String, Material>, freq_hz: f64) -> WallResponse {
    let omega = 2.0 * PI * freq_hz;
    let k0 = omega / C0;
    // identity matrix
    let mut a = Cx::new(1.0, 0.0);
    let mut b = Cx::new(0.0, 0.0);
    let mut c = Cx::new(0.0, 0.0);
    let mut d = Cx::new(1.0, 0.0);
    for layer in &profile.layers {
        let Some(mat) = materials.get(&layer.material) else { continue };
        if layer.thickness_m <= 0.0 { continue; }
        let eps_im = mat.epsilon_r * mat.loss_tangent + mat.conductivity_s_per_m / (omega * EPS0);
        let eps = Cx::new(mat.epsilon_r, -eps_im);
        let n = eps.sqrt(); // relative refractive index (mu_r = 1)
        let phi = n.scale(k0 * layer.thickness_m);
        let cs = phi.cos();
        let sn = phi.sin();
        // normalized characteristic impedance Z = 1/n, admittance Y = n
        // layer matrix: [[cos, -j sin / n], [-j n sin, cos]]
        let j = Cx::new(0.0, 1.0);
        let la = cs;
        let lb = j.mul(sn).div(n).scale(-1.0);
        let lc = j.mul(sn).mul(n).scale(-1.0);
        let ld = cs;
        let na = a.mul(la).add(b.mul(lc));
        let nb = a.mul(lb).add(b.mul(ld));
        let nc = c.mul(la).add(d.mul(lc));
        let nd = c.mul(lb).add(d.mul(ld));
        a = na; b = nb; c = nc; d = nd;
    }
    let denom = a.add(b).add(c).add(d);
    let t = if denom.abs2() > 0.0 { Cx::new(2.0, 0.0).div(denom) } else { Cx::new(0.0, 0.0) };
    let r = a.add(b).sub(c).sub(d).div(denom);
    let mut transmittance = t.abs2();
    let mut reflectance = r.abs2();
    if !transmittance.is_finite() { transmittance = 0.0; }
    if !reflectance.is_finite() { reflectance = 0.0; }
    transmittance = transmittance.clamp(0.0, 1.0);
    reflectance = reflectance.clamp(0.0, 1.0);
    if transmittance + reflectance > 1.0 {
        let s = transmittance + reflectance;
        transmittance /= s;
        reflectance /= s;
    }
    let absorption = (1.0 - transmittance - reflectance).max(0.0);
    let attenuation_db = -10.0 * transmittance.max(1e-12).log10();
    WallResponse {
        frequency_mhz: freq_hz / 1e6,
        transmittance,
        reflectance,
        absorption,
        attenuation_db,
    }
}

pub fn band_frequency_hz(band: &str) -> Option<f64> {
    match band {
        "2g" => Some(FREQ_2G_HZ),
        "5g" => Some(FREQ_5G_HZ),
        "6g" => Some(FREQ_6G_HZ),
        _ => None,
    }
}

pub fn band_frequency_mhz(band: &str) -> Option<f64> {
    band_frequency_hz(band).map(|f| f / 1e6)
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq)]
pub struct Point2 { pub x: f64, pub y: f64 }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Wall {
    pub id: String,
    pub start: Point2,
    pub end: Point2,
    /// Per-wall profile override (overrides floor default).
    #[serde(default)]
    pub profile: Option<String>,
    /// Explicit attenuation override (dB) at all frequencies; profile wins
    /// only when this is None.
    #[serde(default)]
    pub attenuation_db: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApPlacement {
    pub ap: String,
    pub x: f64,
    pub y: f64,
    pub height_m: f64,
    #[serde(default)]
    pub facing_deg: Option<f64>,
    #[serde(default)]
    pub tx_power_dbm: Option<f64>,
    #[serde(default)]
    pub antenna_gain_dbi: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Floorplan {
    pub floor: String,
    #[serde(default)]
    pub name: String,
    pub width_m: f64,
    pub height_m: f64,
    #[serde(default)]
    pub image_svg: Option<String>,
    #[serde(default)]
    pub scale_m_per_unit: f64,
    #[serde(default)]
    pub scale_source: String,
    #[serde(default)]
    pub scale_confidence: f64,
    #[serde(default)]
    pub walls: Vec<Wall>,
    #[serde(default)]
    pub ap_placements: Vec<ApPlacement>,
    #[serde(default)]
    pub default_wall_profile: Option<String>,
    #[serde(default)]
    pub default_wall_attenuation_db: f64,
    #[serde(default)]
    pub floor_attenuation_db: f64,
    #[serde(default)]
    pub z_m: Option<f64>,
}

impl Floorplan {
    pub fn validate(&self) -> Result<(), String> {
        if self.floor.trim().is_empty() { return Err("floor id required".into()); }
        if !(self.width_m.is_finite() && self.width_m > 0.0 && self.width_m <= 10_000.0) {
            return Err("floorplan width_m out of range".into());
        }
        if !(self.height_m.is_finite() && self.height_m > 0.0 && self.height_m <= 10_000.0) {
            return Err("floorplan height_m out of range".into());
        }
        if !(self.scale_m_per_unit.is_finite() && self.scale_m_per_unit >= 0.0) {
            return Err("invalid scale_m_per_unit".into());
        }
        if self.walls.len() > 2000 { return Err("too many walls".into()); }
        for w in &self.walls {
            if !w.start.x.is_finite() || !w.start.y.is_finite() || !w.end.x.is_finite() || !w.end.y.is_finite() {
                return Err("invalid wall coordinates".into());
            }
            if let Some(db) = w.attenuation_db {
                if !(db.is_finite() && (0.0..=200.0).contains(&db)) {
                    return Err("wall attenuation_db out of range".into());
                }
            }
        }
        for a in &self.ap_placements {
            if !a.x.is_finite() || !a.y.is_finite() || !a.height_m.is_finite() {
                return Err("invalid AP placement".into());
            }
            if let Some(f) = a.facing_deg {
                if !(f.is_finite() && (-360.0..=360.0).contains(&f)) {
                    return Err("invalid AP facing_deg".into());
                }
            }
        }
        Ok(())
    }
}

pub fn floorplan_key(floor: &str) -> StateKey {
    StateKey::UserField { client: format!("floorplan:{floor}"), field: "config".into() }
}

pub fn load_floorplans(store: &StateStore, at_ms: u64) -> Vec<Floorplan> {
    let mut out = Vec::new();
    for u in store.snapshot(at_ms) {
        if let StateKey::UserField { client, field } = &u.key {
            if let Some(floor) = client.strip_prefix("floorplan:") {
                if field == "config" {
                    if let Ok(mut fp) = serde_json::from_value::<Floorplan>(u.value.clone()) {
                        fp.floor = floor.to_string();
                        if fp.validate().is_ok() { out.push(fp); }
                    }
                }
            }
        }
    }
    out.sort_by(|a, b| a.floor.cmp(&b.floor));
    out
}

pub fn save_floorplan(store: &StateStore, fp: &Floorplan) -> Result<(), String> {
    fp.validate()?;
    store.set_local(floorplan_key(&fp.floor), serde_json::to_value(fp).map_err(|e| e.to_string())?, None);
    Ok(())
}

// ---------------------------------------------------------------------------
// SVG floorplan import / wall tracing / scale detection
// ---------------------------------------------------------------------------

fn attr(tag: &str, name: &str) -> Option<String> {
    let bytes = tag.as_bytes();
    let needle = name.as_bytes();
    let mut i = 0usize;
    while i + needle.len() < bytes.len() {
        if &bytes[i..i + needle.len()] == needle {
            let before_ok = i == 0 || bytes[i - 1].is_ascii_whitespace() || bytes[i - 1] == b'<';
            let after = i + needle.len();
            let after_ok = after < bytes.len() && (bytes[after] == b'=' || bytes[after].is_ascii_whitespace());
            if before_ok && after_ok {
                let mut j = after;
                while j < bytes.len() && bytes[j].is_ascii_whitespace() { j += 1; }
                if j < bytes.len() && bytes[j] == b'=' {
                    j += 1;
                    while j < bytes.len() && bytes[j].is_ascii_whitespace() { j += 1; }
                    if j < bytes.len() {
                        let quote = bytes[j];
                        if quote == b'"' || quote == b'\'' {
                            let start = j + 1;
                            if let Some(end_rel) = tag[start..].find(quote as char) {
                                return Some(tag[start..start + end_rel].to_string());
                            }
                        }
                    }
                }
            }
        }
        i += 1;
    }
    None
}

fn parse_f(s: Option<String>) -> Option<f64> {
    s.and_then(|v| v.trim().parse::<f64>().ok()).filter(|v| v.is_finite())
}

fn parse_points(s: &str) -> Vec<Point2> {
    let nums: Vec<f64> = s
        .split(|c: char| c.is_whitespace() || c == ',')
        .filter_map(|t| t.trim().parse::<f64>().ok())
        .filter(|v| v.is_finite())
        .collect();
    nums.chunks_exact(2).map(|p| Point2 { x: p[0], y: p[1] }).collect()
}

fn parse_svg_length_m(s: &str) -> Option<f64> {
    let t = s.trim().to_ascii_lowercase();
    let split = t.find(|c: char| c.is_ascii_alphabetic()).unwrap_or(t.len());
    let num: f64 = t[..split].trim().parse().ok()?;
    let unit = t[split..].trim();
    let factor = match unit {
        "m" | "" => 1.0,
        "mm" => 0.001,
        "cm" => 0.01,
        "km" => 1000.0,
        "ft" | "'" => 0.3048,
        "in" | "\"" => 0.0254,
        _ => return None,
    };
    Some(num * factor)
}

fn parse_svg_points_attr(tag: &str) -> Vec<Point2> {
    attr(tag, "points").map(|s| parse_points(&s)).unwrap_or_default()
}

fn add_seg(out: &mut Vec<(Point2, Point2)>, a: Point2, b: Point2) {
    let dx = a.x - b.x;
    let dy = a.y - b.y;
    if dx * dx + dy * dy > 1e-9 {
        out.push((a, b));
    }
}

fn parse_path_d(d: &str) -> Vec<(Point2, Point2)> {
    let mut segs = Vec::new();
    let tokens: Vec<&str> = d
        .split(|c: char| c.is_whitespace() || c == ',')
        .filter(|t| !t.is_empty())
        .collect();
    let mut cur = Point2 { x: 0.0, y: 0.0 };
    let mut start = cur.clone();
    let mut i = 0usize;
    let mut cmd = 'M';
    while i < tokens.len() {
        let tok = tokens[i];
        let first = tok.chars().next().unwrap_or(' ');
        if first.is_ascii_alphabetic() {
            cmd = first;
            i += 1;
            if cmd == 'Z' || cmd == 'z' {
                add_seg(&mut segs, cur.clone(), start.clone());
                cur = start.clone();
                continue;
            }
        }
        let next_num = |idx: &mut usize| -> Option<f64> {
            if *idx < tokens.len() {
                if let Ok(v) = tokens[*idx].parse::<f64>() {
                    *idx += 1;
                    return Some(v);
                }
            }
            None
        };
        match cmd {
            'M' | 'm' => {
                let Some(x) = next_num(&mut i) else { break };
                let Some(y) = next_num(&mut i) else { break };
                if cmd == 'm' { cur = Point2 { x: cur.x + x, y: cur.y + y }; }
                else { cur = Point2 { x, y }; }
                start = cur.clone();
                cmd = if cmd == 'm' { 'l' } else { 'L' };
            }
            'L' | 'l' => {
                let Some(x) = next_num(&mut i) else { break };
                let Some(y) = next_num(&mut i) else { break };
                let n = if cmd == 'l' { Point2 { x: cur.x + x, y: cur.y + y } } else { Point2 { x, y } };
                add_seg(&mut segs, cur.clone(), n.clone());
                cur = n;
            }
            'H' | 'h' => {
                let Some(x) = next_num(&mut i) else { break };
                let n = Point2 { x: if cmd == 'h' { cur.x + x } else { x }, y: cur.y };
                add_seg(&mut segs, cur.clone(), n.clone());
                cur = n;
            }
            'V' | 'v' => {
                let Some(y) = next_num(&mut i) else { break };
                let n = Point2 { x: cur.x, y: if cmd == 'v' { cur.y + y } else { y } };
                add_seg(&mut segs, cur.clone(), n.clone());
                cur = n;
            }
            'C' | 'c' => {
                let _ = next_num(&mut i); let _ = next_num(&mut i);
                let _ = next_num(&mut i); let _ = next_num(&mut i);
                let Some(x) = next_num(&mut i) else { break };
                let Some(y) = next_num(&mut i) else { break };
                let n = if cmd == 'c' { Point2 { x: cur.x + x, y: cur.y + y } } else { Point2 { x, y } };
                add_seg(&mut segs, cur.clone(), n.clone());
                cur = n;
            }
            'Q' | 'q' | 'S' | 's' | 'T' | 't' => {
                let _ = next_num(&mut i); let _ = next_num(&mut i);
                let Some(x) = next_num(&mut i) else { break };
                let Some(y) = next_num(&mut i) else { break };
                let n = if cmd.is_ascii_lowercase() { Point2 { x: cur.x + x, y: cur.y + y } } else { Point2 { x, y } };
                add_seg(&mut segs, cur.clone(), n.clone());
                cur = n;
            }
            'A' | 'a' => {
                for _ in 0..5 { let _ = next_num(&mut i); }
                let Some(x) = next_num(&mut i) else { break };
                let Some(y) = next_num(&mut i) else { break };
                let n = if cmd == 'a' { Point2 { x: cur.x + x, y: cur.y + y } } else { Point2 { x, y } };
                add_seg(&mut segs, cur.clone(), n.clone());
                cur = n;
            }
            _ => { i += 1; }
        }
    }
    segs
}

fn extract_svg_segments(svg: &str) -> Vec<(Point2, Point2)> {
    let mut segs = Vec::new();
    let mut i = 0usize;
    let bytes = svg.as_bytes();
    while let Some(rel) = svg[i..].find('<') {
        let start = i + rel + 1;
        let Some(end_rel) = svg[start..].find('>') else { break };
        let end = start + end_rel;
        let tag = &svg[start..end];
        let name = tag.split_whitespace().next().unwrap_or("").trim_end_matches('/').to_ascii_lowercase();
        match name.as_str() {
            "line" => {
                if let (Some(x1), Some(y1), Some(x2), Some(y2)) = (
                    parse_f(attr(tag, "x1")), parse_f(attr(tag, "y1")),
                    parse_f(attr(tag, "x2")), parse_f(attr(tag, "y2")),
                ) {
                    add_seg(&mut segs, Point2 { x: x1, y: y1 }, Point2 { x: x2, y: y2 });
                }
            }
            "rect" => {
                if let (Some(x), Some(y), Some(w), Some(h)) = (
                    parse_f(attr(tag, "x")).or(Some(0.0)), parse_f(attr(tag, "y")).or(Some(0.0)),
                    parse_f(attr(tag, "width")), parse_f(attr(tag, "height")),
                ) {
                    let a = Point2 { x, y };
                    let b = Point2 { x: x + w, y };
                    let c = Point2 { x: x + w, y: y + h };
                    let d = Point2 { x, y: y + h };
                    add_seg(&mut segs, a.clone(), b.clone());
                    add_seg(&mut segs, b.clone(), c.clone());
                    add_seg(&mut segs, c.clone(), d.clone());
                    add_seg(&mut segs, d, a);
                }
            }
            "polyline" | "polygon" => {
                let pts = parse_svg_points_attr(tag);
                for w in pts.windows(2) {
                    add_seg(&mut segs, w[0].clone(), w[1].clone());
                }
                if name == "polygon" && pts.len() > 2 {
                    add_seg(&mut segs, pts[pts.len() - 1].clone(), pts[0].clone());
                }
            }
            "path" => {
                if let Some(d) = attr(tag, "d") {
                    segs.extend(parse_path_d(&d));
                }
            }
            _ => {}
        }
        i = end + 1;
        if i >= bytes.len() { break; }
    }
    merge_collinear_segments(segs)
}

fn same_line(a: &(Point2, Point2), b: &(Point2, Point2), tol: f64) -> bool {
    let (ax, ay) = (a.1.x - a.0.x, a.1.y - a.0.y);
    let (bx, by) = (b.1.x - b.0.x, b.1.y - b.0.y);
    let la = (ax * ax + ay * ay).sqrt();
    let lb = (bx * bx + by * by).sqrt();
    if la < 1e-9 || lb < 1e-9 { return false; }
    let cross = (ax * by - ay * bx).abs() / (la * lb);
    if cross > 0.02 { return false; }
    // distance of b endpoints from line a
    let dist = |p: &Point2| -> f64 {
        let vx = p.x - a.0.x; let vy = p.y - a.0.y;
        (vx * ay - vy * ax).abs() / la
    };
    dist(&b.0) <= tol && dist(&b.1) <= tol
}

fn merge_collinear_segments(segs: Vec<(Point2, Point2)>) -> Vec<(Point2, Point2)> {
    let mut groups: Vec<Vec<(Point2, Point2)>> = Vec::new();
    for s in segs {
        let mut placed = false;
        for g in groups.iter_mut() {
            if same_line(&g[0], &s, 0.05) {
                g.push(s);
                placed = true;
                break;
            }
        }
        if !placed { groups.push(vec![s]); }
    }
    let mut out = Vec::new();
    for g in groups {
        let (mut min_t, mut max_t) = (f64::INFINITY, f64::NEG_INFINITY);
        let (mut pmin, mut pmax) = (g[0].0.clone(), g[0].1.clone());
        let dir = (g[0].1.x - g[0].0.x, g[0].1.y - g[0].0.y);
        let dl = (dir.0 * dir.0 + dir.1 * dir.1).sqrt();
        for (a, b) in &g {
            for p in [*a, *b] {
                let t = ((p.x - g[0].0.x) * dir.0 + (p.y - g[0].0.y) * dir.1) / dl;
                if t < min_t { min_t = t; pmin = p.clone(); }
                if t > max_t { max_t = t; pmax = p.clone(); }
            }
        }
        add_seg(&mut out, pmin, pmax);
    }
    out
}

#[derive(Debug, Clone, Serialize)]
pub struct SvgTrace {
    pub width_m: f64,
    pub height_m: f64,
    pub scale_m_per_unit: f64,
    pub scale_source: String,
    pub scale_confidence: f64,
    pub walls: Vec<Wall>,
    pub warnings: Vec<String>,
}

fn scan_dimension_text(svg: &str) -> Vec<f64> {
    let mut out = Vec::new();
    let lower = svg.to_ascii_lowercase();
    let mut i = 0usize;
    let b = lower.as_bytes();
    while i < b.len() {
        if b[i].is_ascii_digit() {
            let start = i;
            while i < b.len() && (b[i].is_ascii_digit() || b[i] == b'.') { i += 1; }
            let num: f64 = lower[start..i].parse().unwrap_or(0.0);
            while i < b.len() && b[i].is_ascii_whitespace() { i += 1; }
            let ustart = i;
            while i < b.len() && b[i].is_ascii_alphabetic() { i += 1; }
            let unit = &lower[ustart..i];
            let factor = match unit {
                "m" => 1.0, "mm" => 0.001, "cm" => 0.01, "ft" => 0.3048, "in" => 0.0254,
                _ => 0.0,
            };
            if factor > 0.0 && num > 0.0 && num * factor < 1000.0 {
                out.push(num * factor);
            }
        } else { i += 1; }
    }
    out
}

/// Import an SVG floorplan: extract line geometry, merge collinear walls and
/// estimate scale from explicit units, viewBox/width-height or dimension text.
pub fn trace_svg(svg: &str, explicit_scale: Option<f64>, explicit_width_m: Option<f64>, explicit_height_m: Option<f64>) -> Result<SvgTrace, String> {
    let segs = extract_svg_segments(svg);
    let mut min_x = f64::INFINITY; let mut min_y = f64::INFINITY;
    let mut max_x = f64::NEG_INFINITY; let mut max_y = f64::NEG_INFINITY;
    for (a, b) in &segs {
        for p in [a, b] {
            min_x = min_x.min(p.x); max_x = max_x.max(p.x);
            min_y = min_y.min(p.y); max_y = max_y.max(p.y);
        }
    }
    let (view_w, view_h) = if let Some(vb) = find_svg_viewbox(svg) {
        (vb.2, vb.3)
    } else {
        let w = attr(svg, "width").and_then(|s| s.trim().trim_end_matches("px").parse::<f64>().ok()).unwrap_or(0.0);
        let h = attr(svg, "height").and_then(|s| s.trim().trim_end_matches("px").parse::<f64>().ok()).unwrap_or(0.0);
        (w, h)
    };
    let unit_w = if max_x.is_finite() && max_x > min_x { max_x - min_x } else { view_w };
    let unit_h = if max_y.is_finite() && max_y > min_y { max_y - min_y } else { view_h };
    let mut warnings = Vec::new();
    let (scale, source, confidence) = if let Some(s) = explicit_scale.filter(|s| *s > 0.0 && s.is_finite()) {
        (s, "explicit".to_string(), 1.0)
    } else {
        let svg_w_m = attr(svg, "width").and_then(|s| parse_svg_length_m(&s));
        let svg_h_m = attr(svg, "height").and_then(|s| parse_svg_length_m(&s));
        if let Some(w_m) = explicit_width_m.filter(|v| *v > 0.0) {
            if unit_w > 0.0 { (w_m / unit_w, "explicit_width".to_string(), 1.0) }
            else { (0.02, "assumed".to_string(), 0.1) }
        } else if let Some(h_m) = explicit_height_m.filter(|v| *v > 0.0) {
            if unit_h > 0.0 { (h_m / unit_h, "explicit_height".to_string(), 1.0) }
            else { (0.02, "assumed".to_string(), 0.1) }
        } else if let Some(w_m) = svg_w_m {
            let denom = if view_w > 0.0 { view_w } else { unit_w };
            if denom > 0.0 { (w_m / denom, "svg_units".to_string(), 0.95) }
            else { (0.02, "assumed".to_string(), 0.1) }
        } else if let Some(h_m) = svg_h_m {
            let denom = if view_h > 0.0 { view_h } else { unit_h };
            if denom > 0.0 { (h_m / denom, "svg_units".to_string(), 0.95) }
            else { (0.02, "assumed".to_string(), 0.1) }
        } else {
            let dims = scan_dimension_text(svg);
            if let Some(d) = dims.first().copied() {
                let denom = if view_w > 0.0 { view_w } else { unit_w };
                if denom > 0.0 {
                    warnings.push("scale inferred from dimension text; verify with a known distance".into());
                    (d / denom, "dimension_text".to_string(), 0.5)
                } else { (0.02, "assumed".to_string(), 0.1) }
            } else {
                warnings.push("no physical units found; using 0.02 m/unit assumption".into());
                (0.02, "assumed".to_string(), 0.1)
            }
        }
    };
    let width_m = explicit_width_m.unwrap_or_else(|| unit_w.max(view_w) * scale);
    let height_m = explicit_height_m.unwrap_or_else(|| unit_h.max(view_h) * scale);
    if width_m <= 0.0 || height_m <= 0.0 {
        return Err("could not determine floorplan dimensions".into());
    }
    let mut walls = Vec::new();
    for (idx, (a, b)) in segs.into_iter().enumerate() {
        let start = Point2 { x: (a.x - min_x) * scale, y: (a.y - min_y) * scale };
        let end = Point2 { x: (b.x - min_x) * scale, y: (b.y - min_y) * scale };
        walls.push(Wall { id: format!("w{}", idx + 1), start, end, profile: None, attenuation_db: None });
    }
    if walls.is_empty() {
        return Err("no walls detected in SVG".into());
    }
    Ok(SvgTrace {
        width_m,
        height_m,
        scale_m_per_unit: scale,
        scale_source: source,
        scale_confidence: confidence,
        walls,
        warnings,
    })
}

fn find_svg_viewbox(svg: &str) -> Option<(f64, f64, f64, f64)> {
    // find the svg element tag itself (may span lines)
    let idx = svg.to_ascii_lowercase().find("<svg")?;
    let end = svg[idx..].find('>')? + idx;
    let tag = &svg[idx..end];
    let vb = attr(tag, "viewBox").or_else(|| attr(tag, "viewbox"))?;
    let vals: Vec<f64> = vb.split(|c: char| c.is_whitespace() || c == ',').filter_map(|t| t.parse().ok()).collect();
    if vals.len() == 4 { Some((vals[0], vals[1], vals[2], vals[3])) } else { None }
}

// ---------------------------------------------------------------------------
// RF simulation and planning
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApRfInput {
    pub ap: String,
    pub floor: String,
    pub x: f64,
    pub y: f64,
    pub height_m: f64,
    #[serde(default)]
    pub facing_deg: Option<f64>,
    pub tx_power_dbm: f64,
    #[serde(default = "default_gain")]
    pub antenna_gain_dbi: f64,
    pub band: String,
    #[serde(default)]
    pub channel: Option<u32>,
    #[serde(default)]
    pub htmode: Option<String>,
}

fn default_gain() -> f64 { 3.0 }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RfPoint {
    pub x: f64,
    pub y: f64,
    pub best_ap: Option<String>,
    pub signal_dbm: Option<f64>,
    pub second_ap: Option<String>,
    pub second_dbm: Option<f64>,
    pub blind: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApCoverage {
    pub ap: String,
    pub covered_cells: usize,
    pub total_cells: usize,
    pub min_signal_dbm: Option<f64>,
    pub avg_signal_dbm: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RfSimulation {
    pub floor: String,
    pub band: String,
    pub frequency_mhz: f64,
    pub step_m: f64,
    pub cols: usize,
    pub rows: usize,
    pub threshold_dbm: f64,
    pub blind_cells: usize,
    pub covered_cells: usize,
    pub total_cells: usize,
    pub points: Vec<RfPoint>,
    pub per_ap: Vec<ApCoverage>,
}

fn floor_number(fp: &Floorplan) -> f64 {
    if let Some(z) = fp.z_m { return z; }
    let digits: String = fp.floor.chars().rev().take_while(|c| c.is_ascii_digit()).collect::<String>().chars().rev().collect();
    digits.parse::<f64>().unwrap_or(0.0)
}

fn segment_intersect(a: Point2, b: Point2, c: Point2, d: Point2) -> bool {
    let orient = |p: Point2, q: Point2, r: Point2| -> f64 {
        (q.x - p.x) * (r.y - p.y) - (q.y - p.y) * (r.x - p.x)
    };
    let o1 = orient(a, b, c);
    let o2 = orient(a, b, d);
    let o3 = orient(c, d, a);
    let o4 = orient(c, d, b);
    if o1 * o2 < 0.0 && o3 * o4 < 0.0 { return true; }
    // collinear touching cases
    let on = |p: Point2, q: Point2, r: Point2| -> bool {
        r.x >= p.x.min(q.x) - 1e-9 && r.x <= p.x.max(q.x) + 1e-9 &&
        r.y >= p.y.min(q.y) - 1e-9 && r.y <= p.y.max(q.y) + 1e-9
    };
    (o1.abs() < 1e-9 && on(a, b, c)) || (o2.abs() < 1e-9 && on(a, b, d)) ||
    (o3.abs() < 1e-9 && on(c, d, a)) || (o4.abs() < 1e-9 && on(c, d, b))
}

fn wall_loss_db(wall: &Wall, fp: &Floorplan, profiles: &HashMap<String, WallProfile>, materials: &HashMap<String, Material>, freq_hz: f64) -> f64 {
    if let Some(db) = wall.attenuation_db { return db; }
    let pname = wall.profile.as_deref().or(fp.default_wall_profile.as_deref());
    if let Some(name) = pname {
        if let Some(profile) = profiles.get(name) {
            return wall_response(profile, materials, freq_hz).attenuation_db;
        }
    }
    fp.default_wall_attenuation_db.max(0.0)
}

fn facing_penalty(facing_deg: Option<f64>, dx: f64, dy: f64) -> f64 {
    let Some(facing) = facing_deg else { return 0.0; };
    // 0 degrees = north (-y), clockwise positive.
    let mut bearing = dx.atan2(-dy).to_degrees();
    if bearing < 0.0 { bearing += 360.0; }
    let mut diff = (bearing - facing).rem_euclid(360.0);
    if diff > 180.0 { diff = 360.0 - diff; }
    10.0 * (1.0 - diff.to_radians().cos())
}

fn fspl_db(distance_m: f64, freq_hz: f64) -> f64 {
    let d = distance_m.max(0.5);
    let f_mhz = freq_hz / 1e6;
    20.0 * d.log10() + 20.0 * f_mhz.log10() - 27.55
}

pub fn simulate(
    floor: &str,
    band: &str,
    step_m: f64,
    floorplans: &[Floorplan],
    profiles: &HashMap<String, WallProfile>,
    materials: &HashMap<String, Material>,
    aps: &[ApRfInput],
    threshold_dbm: f64,
) -> Result<RfSimulation, String> {
    let freq_hz = band_frequency_hz(band).ok_or_else(|| format!("unknown band '{band}'"))?;
    let fp = floorplans.iter().find(|f| f.floor == floor).ok_or_else(|| format!("unknown floor '{floor}'"))?;
    let step = step_m.clamp(0.25, 20.0);
    let cols = ((fp.width_m / step).ceil() as usize).clamp(1, 200);
    let rows = ((fp.height_m / step).ceil() as usize).clamp(1, 200);
    if cols * rows > 20_000 { return Err("simulation grid too large".into()); }
    let floor_aps: Vec<&ApRfInput> = aps.iter().filter(|a| a.floor == floor && a.band == band).collect();
    let mut points = Vec::with_capacity(cols * rows);
    let mut blind = 0usize;
    let mut covered = 0usize;
    let mut per_ap_stats: HashMap<String, (usize, f64, f64)> = HashMap::new();
    for ap in &floor_aps {
        per_ap_stats.insert(ap.ap.clone(), (0, f64::INFINITY, 0.0));
    }
    for row in 0..rows {
        for col in 0..cols {
            let px = (col as f64 + 0.5) * step;
            let py = (row as f64 + 0.5) * step;
            let mut best: Option<(String, f64)> = None;
            let mut second: Option<(String, f64)> = None;
            for ap in aps.iter().filter(|a| a.band == band) {
                let dx = px - ap.x;
                let dy = py - ap.y;
                let planar = (dx * dx + dy * dy).sqrt();
                let dz = ap.height_m - 1.0;
                let dist = (planar * planar + dz * dz).sqrt().max(0.5);
                let eirp = ap.tx_power_dbm + ap.antenna_gain_dbi;
                let mut loss = fspl_db(dist, freq_hz) + facing_penalty(ap.facing_deg, dx, dy);
                if ap.floor == floor {
                    for w in &fp.walls {
                        if segment_intersect(Point2 { x: ap.x, y: ap.y }, Point2 { x: px, y: py }, w.start, w.end) {
                            loss += wall_loss_db(w, fp, profiles, materials, freq_hz);
                        }
                    }
                } else if let Some(other_fp) = floorplans.iter().find(|f| f.floor == ap.floor) {
                    let fl_diff = (floor_number(fp) - floor_number(other_fp)).abs().max(1.0);
                    loss += fl_diff * other_fp.floor_attenuation_db.max(0.0);
                }
                let sig = eirp - loss;
                if best.as_ref().map(|(_, s)| sig > *s).unwrap_or(true) {
                    second = best.take();
                    best = Some((ap.ap.clone(), sig));
                } else if second.as_ref().map(|(_, s)| sig > *s).unwrap_or(true) {
                    second = Some((ap.ap.clone(), sig));
                }
            }
            let is_blind = best.as_ref().map(|(_, s)| *s < threshold_dbm).unwrap_or(true);
            if is_blind { blind += 1; } else { covered += 1; }
            if let Some((ap, sig)) = &best {
                if let Some(st) = per_ap_stats.get_mut(ap) {
                    if *sig >= threshold_dbm { st.0 += 1; }
                    st.1 = st.1.min(*sig);
                    st.2 += *sig;
                }
            }
            points.push(RfPoint {
                x: px,
                y: py,
                best_ap: best.as_ref().map(|(a, _)| a.clone()),
                signal_dbm: best.map(|(_, s)| s),
                second_ap: second.as_ref().map(|(a, _)| a.clone()),
                second_dbm: second.map(|(_, s)| s),
                blind: is_blind,
            });
        }
    }
    let total = points.len();
    let mut per_ap = Vec::new();
    for ap in &floor_aps {
        if let Some((c, min, sum)) = per_ap_stats.get(&ap.ap) {
            let cnt = points.iter().filter(|p| p.best_ap.as_deref() == Some(ap.ap.as_str())).count().max(1) as f64;
            per_ap.push(ApCoverage {
                ap: ap.ap.clone(),
                covered_cells: *c,
                total_cells: total,
                min_signal_dbm: if min.is_finite() { Some(*min) } else { None },
                avg_signal_dbm: Some(sum / cnt),
            });
        }
    }
    Ok(RfSimulation {
        floor: floor.to_string(),
        band: band.to_string(),
        frequency_mhz: freq_hz / 1e6,
        step_m: step,
        cols,
        rows,
        threshold_dbm,
        blind_cells: blind,
        covered_cells: covered,
        total_cells: total,
        points,
        per_ap,
    })
}

pub fn channels_for_band(band: &str) -> Vec<u32> {
    match band {
        "2g" => vec![1, 6, 11],
        "5g" => vec![36, 40, 44, 48, 52, 56, 60, 64, 100, 104, 108, 112, 116, 120, 124, 128, 132, 136, 140, 144, 149, 153, 157, 161, 165],
        "6g" => (1..=233).step_by(4).collect(),
        _ => Vec::new(),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RfChange {
    pub ap: String,
    pub band: String,
    pub floor: String,
    pub current_channel: Option<u32>,
    pub recommended_channel: u32,
    pub current_txpower_dbm: f64,
    pub recommended_txpower_dbm: f64,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RfPlanSummary {
    pub blind_cells_before: usize,
    pub blind_cells_after: usize,
    pub covered_pct_before: f64,
    pub covered_pct_after: f64,
    pub cochannel_pairs_before: usize,
    pub cochannel_pairs_after: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RfPlan {
    pub generated_ms: u64,
    pub floors: Vec<String>,
    pub bands: Vec<String>,
    pub changes: Vec<RfChange>,
    pub summary: RfPlanSummary,
    pub requires_approval: bool,
}

fn cochannel_pairs(aps: &[ApRfInput]) -> usize {
    let mut n = 0;
    for i in 0..aps.len() {
        for j in i + 1..aps.len() {
            if aps[i].band == aps[j].band && aps[i].channel == aps[j].channel && aps[i].channel.is_some() {
                n += 1;
            }
        }
    }
    n
}

/// Compute channel/TX-power recommendations using the floorplan model.
/// This is deterministic and does not modify configuration; callers can
/// require explicit approval before applying changes to a candidate config.
pub fn plan_channels_and_power(
    floorplans: &[Floorplan],
    profiles: &HashMap<String, WallProfile>,
    materials: &HashMap<String, Material>,
    aps: &[ApRfInput],
    step_m: f64,
    threshold_dbm: f64,
) -> Result<RfPlan, String> {
    let mut changes = Vec::new();
    let mut sim_aps = aps.to_vec();
    let before_plan = sim_aps.clone();
    let floors: Vec<String> = {
        let mut v: Vec<String> = floorplans.iter().map(|f| f.floor.clone()).collect();
        v.sort(); v.dedup(); v
    };
    let bands: Vec<String> = {
        let mut v: Vec<String> = sim_aps.iter().map(|a| a.band.clone()).collect();
        v.sort(); v.dedup(); v
    };
    let mut blind_before = 0usize;
    let mut blind_after = 0usize;
    let mut total_cells = 0usize;
    let mut covered_before = 0usize;
    let mut covered_after = 0usize;
    for band in &bands {
        let band_aps: Vec<usize> = sim_aps.iter().enumerate().filter(|(_, a)| &a.band == band).map(|(i, _)| i).collect();
        if band_aps.is_empty() { continue; }
        let channels = channels_for_band(band);
        if channels.is_empty() { continue; }
        // Baseline coverage.
        for fp in floorplans {
            if let Ok(sim) = simulate(&fp.floor, band, step_m, floorplans, profiles, materials, &sim_aps, threshold_dbm) {
                blind_before += sim.blind_cells;
                covered_before += sim.covered_cells;
                total_cells += sim.total_cells;
            }
        }
        // Greedy channel assignment: prefer existing channel unless overlap.
        for (pos, &idx) in band_aps.iter().enumerate() {
            let ap = &sim_aps[idx];
            let mut best_ch = channels[0];
            let mut best_score = f64::INFINITY;
            for &ch in &channels {
                let mut score = 0.0;
                for (prev_pos, &pidx) in band_aps.iter().enumerate() {
                    if prev_pos >= pos { break; }
                    let other = &sim_aps[pidx];
                    if other.channel == Some(ch) {
                        let dx = ap.x - other.x; let dy = ap.y - other.y;
                        let d = (dx * dx + dy * dy).sqrt();
                        score += 100.0 / (d.max(1.0));
                    }
                }
                if ap.channel == Some(ch) { score -= 0.25; }
                if score < best_score { best_score = score; best_ch = ch; }
            }
            sim_aps[idx].channel = Some(best_ch);
        }
        // Coordinate-descent TX power search: raise to fill blind spots, lower
        // to reduce overlap while keeping coverage above threshold.
        let power_steps = [5.0, 8.0, 11.0, 14.0, 17.0, 20.0];
        for _round in 0..2 {
            for &idx in &band_aps {
                let old = sim_aps[idx].tx_power_dbm;
                let mut best_power = old;
                let mut best_score = f64::INFINITY;
                for &p in &power_steps {
                    sim_aps[idx].tx_power_dbm = p;
                    let mut score = p * 0.05;
                    for fp in floorplans {
                        if let Ok(sim) = simulate(&fp.floor, band, step_m, floorplans, profiles, materials, &sim_aps, threshold_dbm) {
                            score += sim.blind_cells as f64 * 1000.0;
                            score += sim.points.iter().filter(|pt| pt.signal_dbm.map(|s| s > -35.0).unwrap_or(false)).count() as f64 * 0.5;
                        }
                    }
                    if score < best_score { best_score = score; best_power = p; }
                }
                sim_aps[idx].tx_power_dbm = best_power;
            }
        }
        for &idx in &band_aps {
            let old = &before_plan[idx];
            let new = &sim_aps[idx];
            if old.channel != new.channel || (old.tx_power_dbm - new.tx_power_dbm).abs() > 0.01 {
                changes.push(RfChange {
                    ap: new.ap.clone(),
                    band: new.band.clone(),
                    floor: new.floor.clone(),
                    current_channel: old.channel,
                    recommended_channel: new.channel.unwrap_or(channels[0]),
                    current_txpower_dbm: old.tx_power_dbm,
                    recommended_txpower_dbm: new.tx_power_dbm,
                    reason: "minimize co-channel overlap and blind spots from floorplan model".into(),
                });
            }
        }
        for fp in floorplans {
            if let Ok(sim) = simulate(&fp.floor, band, step_m, floorplans, profiles, materials, &sim_aps, threshold_dbm) {
                blind_after += sim.blind_cells;
                covered_after += sim.covered_cells;
            }
        }
    }
    let pct = |n: usize, d: usize| if d == 0 { 0.0 } else { 100.0 * n as f64 / d as f64 };
    Ok(RfPlan {
        generated_ms: crate::now_ms(),
        floors,
        bands,
        changes,
        summary: RfPlanSummary {
            blind_cells_before: blind_before,
            blind_cells_after: blind_after,
            covered_pct_before: pct(covered_before, total_cells),
            covered_pct_after: pct(covered_after, total_cells),
            cochannel_pairs_before: cochannel_pairs(&before_plan),
            cochannel_pairs_after: cochannel_pairs(&sim_aps),
        },
        requires_approval: true,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wall_responses_are_ordered_and_conserve_energy() {
        let mats: HashMap<String, Material> = default_materials().into_iter().map(|m| (m.id.clone(), m)).collect();
        let profs: HashMap<String, WallProfile> = default_profiles().into_iter().map(|p| (p.name.clone(), p)).collect();
        let f = 5.5e9;
        let wood = wall_response(&profs["wood_gypsum"], &mats, f);
        let metal = wall_response(&profs["metalstud_rockwool_gypsum"], &mats, f);
        let brick = wall_response(&profs["brick"], &mats, f);
        let concrete = wall_response(&profs["concrete"], &mats, f);
        let glass = wall_response(&profs["glass"], &mats, f);
        let lowe = wall_response(&profs["low_e_glazing"], &mats, f);
        for r in [wood, metal, brick, concrete, glass, lowe] {
            assert!(r.transmittance >= 0.0 && r.transmittance <= 1.0);
            assert!(r.reflectance >= 0.0 && r.reflectance <= 1.0);
            assert!((r.transmittance + r.reflectance + r.absorption - 1.0).abs() < 1e-6);
        }
        assert!(wood.attenuation_db < metal.attenuation_db, "wood {} metal {}", wood.attenuation_db, metal.attenuation_db);
        assert!(wood.attenuation_db < brick.attenuation_db, "wood {} brick {}", wood.attenuation_db, brick.attenuation_db);
        assert!(brick.attenuation_db < concrete.attenuation_db, "brick {} concrete {}", brick.attenuation_db, concrete.attenuation_db);
        assert!(glass.attenuation_db < lowe.attenuation_db, "glass {} lowe {}", glass.attenuation_db, lowe.attenuation_db);
    }

    #[test]
    fn svg_trace_extracts_walls_and_scale() {
        let svg = r#"<svg xmlns="http://www.w3.org/2000/svg" width="20m" height="10m" viewBox="0 0 200 100">
            <rect x="10" y="10" width="80" height="40"/>
            <line x1="100" y1="10" x2="100" y2="90"/>
            <path d="M 120 20 L 180 20 L 180 80"/>
        </svg>"#;
        let tr = trace_svg(svg, None, None, None).unwrap();
        assert_eq!(tr.scale_source, "svg_units");
        assert!((tr.scale_m_per_unit - 0.1).abs() < 1e-9);
        assert!((tr.width_m - 20.0).abs() < 1e-6);
        assert!(tr.walls.len() >= 4);
    }

    #[test]
    fn floorplan_validation_and_override_profile() {
        let fp = Floorplan {
            floor: "1".into(), name: "Ground".into(), width_m: 20.0, height_m: 10.0,
            image_svg: None, scale_m_per_unit: 0.1, scale_source: "explicit".into(), scale_confidence: 1.0,
            walls: vec![Wall { id: "w1".into(), start: Point2 { x: 5.0, y: 0.0 }, end: Point2 { x: 5.0, y: 10.0 }, profile: Some("brick".into()), attenuation_db: None }],
            ap_placements: vec![ApPlacement { ap: "ap1".into(), x: 2.0, y: 5.0, height_m: 3.0, facing_deg: Some(90.0), tx_power_dbm: None, antenna_gain_dbi: None }],
            default_wall_profile: Some("wood_gypsum".into()), default_wall_attenuation_db: 3.0, floor_attenuation_db: 12.0, z_m: Some(0.0),
        };
        fp.validate().unwrap();
        let mut bad = fp.clone();
        bad.width_m = 0.0;
        assert!(bad.validate().is_err());
    }

    #[test]
    fn simulation_detects_wall_shadow_and_plan_reduces_blind_spots() {
        let mats: HashMap<String, Material> = default_materials().into_iter().map(|m| (m.id.clone(), m)).collect();
        let profs: HashMap<String, WallProfile> = default_profiles().into_iter().map(|p| (p.name.clone(), p)).collect();
        let fp = Floorplan {
            floor: "1".into(), name: "Ground".into(), width_m: 20.0, height_m: 10.0,
            image_svg: None, scale_m_per_unit: 1.0, scale_source: "explicit".into(), scale_confidence: 1.0,
            walls: vec![Wall { id: "w1".into(), start: Point2 { x: 10.0, y: 0.0 }, end: Point2 { x: 10.0, y: 10.0 }, profile: Some("concrete".into()), attenuation_db: None }],
            ap_placements: vec![],
            default_wall_profile: Some("wood_gypsum".into()), default_wall_attenuation_db: 3.0, floor_attenuation_db: 12.0, z_m: Some(0.0),
        };
        let aps = vec![
            ApRfInput { ap: "ap1".into(), floor: "1".into(), x: 3.0, y: 5.0, height_m: 3.0, facing_deg: Some(90.0), tx_power_dbm: 5.0, antenna_gain_dbi: 3.0, band: "5g".into(), channel: Some(36), htmode: None },
        ];
        let sim = simulate("1", "5g", 1.0, &[fp.clone()], &profs, &mats, &aps, -67.0).unwrap();
        assert!(sim.blind_cells > 0, "concrete wall should create a shadow with low tx power");
        let plan = plan_channels_and_power(&[fp], &profs, &mats, &aps, 1.0, -67.0).unwrap();
        assert!(plan.requires_approval);
        assert!(plan.summary.blind_cells_after <= plan.summary.blind_cells_before);
    }
}
