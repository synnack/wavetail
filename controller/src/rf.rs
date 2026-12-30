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
use serde::de::Error as _;
use std::collections::HashMap;
use std::f64::consts::PI;
use std::sync::OnceLock;

const MM_PER_M: f64 = 1000.0;

// Floorplan geometry is validated well inside i64 range; rounding to the
// nearest millimetre is intentional.
fn m_to_mm(value: f64) -> i64 {
    (value * MM_PER_M).round() as i64
}

fn mm_to_m(value: f64) -> f64 {
    value / MM_PER_M
}

const C0: f64 = 299_792_458.0;
const EPS0: f64 = 8.854_187_812_8e-12;
const FREQ_2G_HZ: f64 = 2_437_000_000.0;
const FREQ_5G_HZ: f64 = 5_500_000_000.0;
const FREQ_6G_HZ: f64 = 6_115_000_000.0;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Material {
    #[serde(default)]
    pub id: String,
    pub name: String,
    /// Real part of the complex refractive index n (dimensionless).
    #[serde(default)]
    pub refractive_index: Option<f64>,
    /// Power absorption coefficient alpha in Np/m. With `n_c` = n - j*kappa,
    /// kappa = alpha / (2*k0) and intensity decays as exp(-alpha*z).
    #[serde(default)]
    pub absorption_coefficient_np_per_m: Option<f64>,
    /// Optional extra bulk conductivity (S/m), for conductive layers/films.
    #[serde(default)]
    pub conductivity_s_per_m: f64,
    /// Legacy/alternative relative permittivity fields; used only when the
    /// explicit `refractive_index/absorption` coefficient pair is absent.
    #[serde(default)]
    pub epsilon_r: Option<f64>,
    #[serde(default)]
    pub loss_tangent: Option<f64>,
    /// ITU-R P.2040 frequency-dependent material model:
    /// `epsilon_r`' = a * `f_GHz^b`, sigma = c * `f_GHz^d` (S/m).
    #[serde(default)]
    pub permittivity_a: Option<f64>,
    #[serde(default)]
    pub permittivity_b: Option<f64>,
    #[serde(default)]
    pub conductivity_c: Option<f64>,
    #[serde(default)]
    pub conductivity_d: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WallLayer {
    pub material: String,
    pub thickness_m: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WallPath {
    /// Fraction of wall area following this layer stack (sum over paths = 1).
    pub fraction: f64,
    pub layers: Vec<WallLayer>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WallProfile {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub layers: Vec<WallLayer>,
    /// Optional lateral/parallel paths for heterogeneous walls (e.g. periodic
    /// steel studs in an insulated partition). Empty means `layers` is the
    /// single full-wall stack.
    #[serde(default)]
    pub parallel_paths: Vec<WallPath>,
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
    let itu = |id: &str, name: &str, a: f64, b: f64, c: f64, d: f64| Material {
        id: id.into(), name: name.into(),
        refractive_index: None, absorption_coefficient_np_per_m: None,
        conductivity_s_per_m: 0.0, epsilon_r: None, loss_tangent: None,
        permittivity_a: Some(a), permittivity_b: Some(b),
        conductivity_c: Some(c), conductivity_d: Some(d),
    };
    let explicit = |id: &str, name: &str, n: f64, alpha: f64, sigma: f64| Material {
        id: id.into(), name: name.into(),
        refractive_index: Some(n), absorption_coefficient_np_per_m: Some(alpha),
        conductivity_s_per_m: sigma, epsilon_r: None, loss_tangent: None,
        permittivity_a: None, permittivity_b: None,
        conductivity_c: None, conductivity_d: None,
    };
    vec![
        // ITU-R P.2040-3 Table 3 (1-100 GHz) for standard building materials.
        itu("wood", "Wood", 1.99, 0.0, 0.0047, 1.0718),
        itu("gypsum", "Plasterboard / gypsum board", 2.73, 0.0, 0.0085, 0.9395),
        // Mineral-fibre insulation approximated by ITU ceiling board (low-loss porous board).
        itu("rockwool", "Rockwool insulation (ceiling-board approximation)", 1.48, 0.0, 0.0011, 1.0750),
        // Galvanised sheet-steel studs; sparse in the wall plane (see the
        // metalstud_rockwool_gypsum parallel-path profile).
        explicit("metal_stud", "Galvanised steel stud (sheet steel)", 1.0, 0.0, 5_000_000.0),
        itu("brick", "Brick", 3.91, 0.0, 0.0238, 0.16),
        itu("concrete", "Concrete", 5.24, 0.0, 0.0462, 0.7822),
        itu("glass", "Glass", 6.31, 0.0, 0.0036, 1.3394),
        // Low-e coating: ~10 ohm/sq conductive sheet (20 nm silver-like film).
        explicit("metal_film", "Low-e conductive film (~10 ohm/sq)", 1.0, 0.0, 5_000_000.0),
        explicit("air", "Air", 1.00, 0.0, 0.0),
    ]
}

fn default_profiles() -> Vec<WallProfile> {
    let l = |m: &str, t: f64| WallLayer { material: m.into(), thickness_m: t };
    vec![
        WallProfile { name: "wood_gypsum".into(), description: "Wood stud + gypsum board".into(), layers: vec![l("gypsum", 0.0125), l("wood", 0.09), l("gypsum", 0.0125)], parallel_paths: vec![] },
        // Steel studs at ~600 mm centres (~50-60 mm flange, ~10% of wall
        // area) with rockwool between and gypsum boards. Modelled as an
        // area-weighted parallel mix of the insulated cavity path (90%) and
        // the steel-stud path (10%); a continuous metal sheet is wrong.
        WallProfile {
            name: "metalstud_rockwool_gypsum".into(),
            description: "Steel studs @600mm + rockwool + gypsum (10% stud area)".into(),
            layers: vec![],
            parallel_paths: vec![
                WallPath { fraction: 0.90, layers: vec![l("gypsum", 0.0125), l("rockwool", 0.09), l("gypsum", 0.0125)] },
                WallPath { fraction: 0.10, layers: vec![l("gypsum", 0.0125), l("metal_stud", 0.0006), l("rockwool", 0.0894), l("gypsum", 0.0125)] },
            ],
        },
        WallProfile { name: "brick".into(), description: "Solid brick".into(), layers: vec![l("brick", 0.10)], parallel_paths: vec![] },
        WallProfile { name: "concrete".into(), description: "Reinforced concrete".into(), layers: vec![l("concrete", 0.20)], parallel_paths: vec![] },
        WallProfile { name: "glass".into(), description: "Single glazing".into(), layers: vec![l("glass", 0.006)], parallel_paths: vec![] },
        WallProfile { name: "low_e_glazing".into(), description: "Low-e double glazing with metal film".into(), layers: vec![l("glass", 0.006), l("metal_film", 0.000_000_02), l("glass", 0.006)], parallel_paths: vec![] },
        WallProfile { name: "open".into(), description: "Open doorway / no wall".into(), layers: vec![], parallel_paths: vec![] },
    ]
}

pub fn load_materials(store: &StateStore, at_ms: u64) -> HashMap<String, Material> {
    let mut out: HashMap<String, Material> = default_materials()
        .into_iter()
        .map(|m| (m.id.clone(), m))
        .collect();
    for (client, field, value) in store.control_prefix_entries("material:", at_ms) {
        if field == "config" {
            if let Some(id) = client.strip_prefix("material:") {
                if let Ok(mut m) = serde_json::from_value::<Material>(value) {
                    m.id = id.to_string();
                    out.insert(id.to_string(), m);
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
    for (client, field, value) in store.control_prefix_entries("wallprofile:", at_ms) {
        if field == "config" {
            if let Some(name) = client.strip_prefix("wallprofile:") {
                if let Ok(mut p) = serde_json::from_value::<WallProfile>(value) {
                    p.name = name.to_string();
                    out.insert(name.to_string(), p);
                }
            }
        }
    }
    out
}

#[must_use] pub fn default_material_list() -> Vec<Material> { default_materials() }
#[must_use] pub fn default_profile_list() -> Vec<WallProfile> { default_profiles() }

/// # Errors
///
/// Returns an error when the operation fails or input is invalid.
pub fn validate_profile(profile: &WallProfile, materials: &HashMap<String, Material, impl std::hash::BuildHasher>) -> Result<(), String> {
    if profile.name.trim().is_empty() {
        return Err("wall profile name required".into());
    }
    let validate_layers = |layers: &[WallLayer]| -> Result<(), String> {
        if layers.len() > 16 {
            return Err("wall profile has too many layers".into());
        }
        for layer in layers {
            if !materials.contains_key(&layer.material) {
                return Err(format!("unknown material '{}'", layer.material));
            }
            if !(layer.thickness_m.is_finite() && layer.thickness_m >= 0.0 && layer.thickness_m <= 5.0) {
                return Err(format!("invalid layer thickness {} m", layer.thickness_m));
            }
        }
        Ok(())
    };
    if profile.parallel_paths.is_empty() {
        validate_layers(&profile.layers)
    } else {
        if !profile.layers.is_empty() {
            return Err("wall profile must use either layers or parallel_paths, not both".into());
        }
        if profile.parallel_paths.len() > 16 {
            return Err("wall profile has too many parallel paths".into());
        }
        let mut sum = 0.0;
        for path in &profile.parallel_paths {
            if !(path.fraction.is_finite() && path.fraction > 0.0 && path.fraction <= 1.0) {
                return Err(format!("invalid parallel path fraction {}", path.fraction));
            }
            sum += path.fraction;
            validate_layers(&path.layers)?;
        }
        if (sum - 1.0).abs() > 1e-6 {
            return Err(format!("parallel path fractions must sum to 1 (got {sum})"));
        }
        Ok(())
    }
}

/// # Errors
///
/// Returns an error when the operation fails or input is invalid.
pub fn validate_material(material: &Material) -> Result<(), String> {
    if material.id.trim().is_empty() {
        return Err("material id required".into());
    }
    let itu_fields = [material.permittivity_a, material.permittivity_b, material.conductivity_c, material.conductivity_d];
    if itu_fields.iter().any(std::option::Option::is_some) {
        let permittivity_a = material.permittivity_a.ok_or("permittivity_a required with ITU model")?;
        let permittivity_b = material.permittivity_b.ok_or("permittivity_b required with ITU model")?;
        let conductivity_c = material.conductivity_c.ok_or("conductivity_c required with ITU model")?;
        let conductivity_d = material.conductivity_d.ok_or("conductivity_d required with ITU model")?;
        if !(permittivity_a.is_finite() && (0.5..=100.0).contains(&permittivity_a)) { return Err("permittivity_a out of range".into()); }
        if !(permittivity_b.is_finite() && (-10.0..=10.0).contains(&permittivity_b)) { return Err("permittivity_b out of range".into()); }
        if !(conductivity_c.is_finite() && (0.0..=1e6).contains(&conductivity_c)) { return Err("conductivity_c out of range".into()); }
        if !(conductivity_d.is_finite() && (-10.0..=10.0).contains(&conductivity_d)) { return Err("conductivity_d out of range".into()); }
    } else if material.refractive_index.is_some() || material.absorption_coefficient_np_per_m.is_some() {
        let refractive_index = material.refractive_index.ok_or("refractive_index required with absorption coefficient")?;
        let permittivity_a = material.absorption_coefficient_np_per_m.ok_or("absorption_coefficient_np_per_m required with refractive index")?;
        if !(refractive_index.is_finite() && (0.5..=200.0).contains(&refractive_index)) {
            return Err("refractive_index out of range".into());
        }
        if !(permittivity_a.is_finite() && (0.0..=1e9).contains(&permittivity_a)) {
            return Err("absorption_coefficient_np_per_m out of range".into());
        }
    } else {
        let er = material.epsilon_r.ok_or("permittivity_a..d, refractive_index/absorption_coefficient or epsilon_r required")?;
        let lt = material.loss_tangent.ok_or("loss_tangent required with epsilon_r")?;
        if !(er.is_finite() && (0.5..=100.0).contains(&er)) {
            return Err("epsilon_r out of range".into());
        }
        if !(lt.is_finite() && (0.0..=10.0).contains(&lt)) {
            return Err("loss_tangent out of range".into());
        }
    }
    if !(material.conductivity_s_per_m.is_finite() && (0.0..=1e9).contains(&material.conductivity_s_per_m)) {
        return Err("conductivity out of range".into());
    }
    Ok(())
}

/// Evaluate a single series layer stack at one frequency using a multilayer
/// transmission-line matrix.
fn wall_response_layers(layers: &[WallLayer], materials: &HashMap<String, Material, impl std::hash::BuildHasher>, freq_hz: f64) -> WallResponse {
    let omega = 2.0 * PI * freq_hz;
    let k0 = omega / C0;
    // identity matrix
    let mut matrix00 = Cx::new(1.0, 0.0);
    let mut matrix01 = Cx::new(0.0, 0.0);
    let mut matrix10 = Cx::new(0.0, 0.0);
    let mut matrix11 = Cx::new(1.0, 0.0);
    for layer in layers {
        let Some(mat) = materials.get(&layer.material) else { continue };
        if layer.thickness_m <= 0.0 { continue; }
        let layer_n = complex_material_n(mat, freq_hz);
        let phi = layer_n.scale(k0 * layer.thickness_m);
        let cs = phi.cos();
        let sn = phi.sin();
        // normalized characteristic impedance Z = 1/n, admittance Y = n
        // layer matrix: [[cos, -j sin / n], [-j n sin, cos]]
        let imaginary = Cx::new(0.0, 1.0);
        let la = cs;
        let lb = imaginary.mul(sn).div(layer_n);
        let lc = imaginary.mul(sn).mul(layer_n);
        let ld = cs;
        let na = matrix00.mul(la).add(matrix01.mul(lc));
        let nb = matrix00.mul(lb).add(matrix01.mul(ld));
        let nc = matrix10.mul(la).add(matrix11.mul(lc));
        let nd = matrix10.mul(lb).add(matrix11.mul(ld));
        matrix00 = na; matrix01 = nb; matrix10 = nc; matrix11 = nd;
    }
    let denom = matrix00.add(matrix01).add(matrix10).add(matrix11);
    let t_coeff = if denom.abs2() > 0.0 { Cx::new(2.0, 0.0).div(denom) } else { Cx::new(0.0, 0.0) };
    let r_coeff = matrix00.add(matrix01).sub(matrix10).sub(matrix11).div(denom);
    let mut transmittance = t_coeff.abs2();
    let mut reflectance = r_coeff.abs2();
    if !transmittance.is_finite() { transmittance = 0.0; }
    if !reflectance.is_finite() { reflectance = 0.0; }
    transmittance = transmittance.clamp(0.0, 1.0);
    reflectance = reflectance.clamp(0.0, 1.0);
    if transmittance + reflectance > 1.0 {
        let sum_tr = transmittance + reflectance;
        transmittance /= sum_tr;
        reflectance /= sum_tr;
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

/// Evaluate a wall profile at one frequency using a multilayer
/// transmission-line matrix. Heterogeneous profiles with parallel paths are
/// incoherently area-weighted (T = sum `f_i` `T_i`, R = sum `f_i` `R_i`), which is
/// appropriate when the lateral structure (e.g. studs at 600 mm) is large
/// compared to the wavelength.
#[must_use] pub fn wall_response(profile: &WallProfile, materials: &HashMap<String, Material, impl std::hash::BuildHasher>, freq_hz: f64) -> WallResponse {
    if profile.parallel_paths.is_empty() {
        return wall_response_layers(&profile.layers, materials, freq_hz);
    }
    let mut transmittance = 0.0;
    let mut reflectance = 0.0;
    let mut total_fraction = 0.0;
    for path in &profile.parallel_paths {
        let r = wall_response_layers(&path.layers, materials, freq_hz);
        transmittance += path.fraction * r.transmittance;
        reflectance += path.fraction * r.reflectance;
        total_fraction += path.fraction;
    }
    if total_fraction > 0.0 {
        transmittance /= total_fraction;
        reflectance /= total_fraction;
    }
    transmittance = transmittance.clamp(0.0, 1.0);
    reflectance = reflectance.clamp(0.0, 1.0);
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

#[must_use] pub fn band_frequency_hz(band: &str) -> Option<f64> {
    match band {
        "2g" => Some(FREQ_2G_HZ),
        "5g" => Some(FREQ_5G_HZ),
        "6g" => Some(FREQ_6G_HZ),
        _ => None,
    }
}

#[must_use] pub fn band_frequency_mhz(band: &str) -> Option<f64> {
    band_frequency_hz(band).map(|f| f / 1e6)
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq)]
pub struct Point2 { pub x: f64, pub y: f64 }

#[derive(Serialize)]
struct MmPoint { x: i64, y: i64 }

#[derive(Deserialize)]
struct MmPointWire { x: f64, y: f64 }

impl From<MmPointWire> for Point2 {
    fn from(p: MmPointWire) -> Self {
        Self { x: mm_to_m(p.x), y: mm_to_m(p.y) }
    }
}

impl From<Point2> for MmPoint {
    fn from(p: Point2) -> Self {
        Self { x: m_to_mm(p.x), y: m_to_mm(p.y) }
    }
}

#[derive(Debug, Clone)]
pub struct Wall {
    pub id: String,
    pub start: Point2,
    pub end: Point2,
    /// Per-wall profile override (overrides floor default).
    pub profile: Option<String>,
    /// Explicit attenuation override (dB) at all frequencies; profile wins
    /// only when this is None.
    pub attenuation_db: Option<f64>,
}

#[derive(Serialize)]
struct WallSer<'a> {
    id: &'a str,
    start: MmPoint,
    end: MmPoint,
    profile: &'a Option<String>,
    attenuation_db: Option<f64>,
}

impl Serialize for Wall {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        WallSer {
            id: &self.id,
            start: self.start.into(),
            end: self.end.into(),
            profile: &self.profile,
            attenuation_db: self.attenuation_db,
        }.serialize(s)
    }
}

#[derive(Deserialize)]
struct WallWire {
    id: String,
    start: MmPointWire,
    end: MmPointWire,
    #[serde(default)]
    profile: Option<String>,
    #[serde(default)]
    attenuation_db: Option<f64>,
}

impl<'de> Deserialize<'de> for Wall {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let w = WallWire::deserialize(d)?;
        Ok(Self {
            id: w.id,
            start: w.start.into(),
            end: w.end.into(),
            profile: w.profile,
            attenuation_db: w.attenuation_db,
        })
    }
}

/// Built-in antenna models. Directional profiles apply a beam pattern around
/// the configured azimuth/elevation; omni profiles are orientation-independent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AntennaProfile {
    CeilingOmni,
    Omni,
    WallPanel,
    Directional,
}

impl AntennaProfile {
    #[must_use] pub fn parse(name: &str) -> Option<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "ceiling-omni" | "ceiling" => Some(Self::CeilingOmni),
            "omni" => Some(Self::Omni),
            "wall-panel" | "panel" => Some(Self::WallPanel),
            "directional" => Some(Self::Directional),
            _ => None,
        }
    }

    #[must_use] pub fn as_str(self) -> &'static str {
        match self {
            Self::CeilingOmni => "ceiling-omni",
            Self::Omni => "omni",
            Self::WallPanel => "wall-panel",
            Self::Directional => "directional",
        }
    }

    #[must_use] pub fn default_gain_dbi(self) -> f64 {
        match self {
            Self::CeilingOmni | Self::Omni => 3.0,
            Self::WallPanel => 6.0,
            Self::Directional => 8.0,
        }
    }

    #[must_use] pub fn default_elevation_deg(self) -> f64 {
        match self {
            Self::CeilingOmni => -90.0,
            Self::Omni | Self::WallPanel | Self::Directional => 0.0,
        }
    }

    #[must_use] pub fn is_directional(self) -> bool {
        matches!(self, Self::WallPanel | Self::Directional)
    }

    fn pattern_loss_db(self, azimuth_deg: Option<f64>, elevation_deg: Option<f64>, dx: f64, dy: f64, dz: f64) -> f64 {
        let (hpbw_h, hpbw_v, ftb_db) = match self {
            Self::CeilingOmni | Self::Omni => return 0.0,
            Self::WallPanel => (90.0, 60.0, 20.0),
            Self::Directional => (45.0, 45.0, 25.0),
        };
        let az = azimuth_deg.unwrap_or(0.0).to_radians();
        let el = elevation_deg.unwrap_or(self.default_elevation_deg()).to_radians();
        let (sa, ca, se, ce) = (az.sin(), az.cos(), el.sin(), el.cos());
        // Boresight and local horizontal/vertical axes.
        let b = [sa * ce, -ca * ce, se];
        let h = [ca, sa, 0.0];
        let v = [-sa * se, ca * se, ce];
        let len = (dx * dx + dy * dy + dz * dz).sqrt();
        if len < 1e-9 { return 0.0; }
        let (ux, uy, uz) = (dx / len, dy / len, dz / len);
        let db = ux * b[0] + uy * b[1] + uz * b[2];
        if db <= 0.0 { return ftb_db; }
        let dh = ux * h[0] + uy * h[1] + uz * h[2];
        let dv = ux * v[0] + uy * v[1] + uz * v[2];
        let theta_h = (dh / db).atan();
        let theta_v = (dv / db).atan();
        let exponent = |hpbw_deg: f64| {
            let c = (hpbw_deg.to_radians() * 0.5).cos();
            0.5f64.ln() / c.ln()
        };
        let power_h = theta_h.cos().max(0.0).powf(exponent(hpbw_h));
        let power_v = theta_v.cos().max(0.0).powf(exponent(hpbw_v));
        let floor = 10.0f64.powf(-ftb_db / 10.0);
        let power = (power_h * power_v).max(floor);
        (-10.0 * power.log10()).clamp(0.0, ftb_db)
    }
}

#[derive(Debug, Clone)]
pub struct ApPlacement {
    pub ap: String,
    pub x: f64,
    pub y: f64,
    pub height_m: f64,
    /// Legacy horizontal azimuth field kept for existing state/config records.
    pub facing_deg: Option<f64>,
    /// Antenna azimuth: 0 = north (-y), clockwise positive.
    pub azimuth_deg: Option<f64>,
    /// Antenna elevation: -90 = straight down (ceiling omni default), 0 = horizon, +90 = up.
    pub elevation_deg: Option<f64>,
    pub tx_power_dbm: Option<f64>,
    pub antenna_gain_dbi: Option<f64>,
    /// Built-in antenna profile (ceiling-omni, omni, wall-panel, directional).
    pub antenna_profile: Option<String>,
}

#[derive(Serialize)]
struct ApPlacementSer<'a> {
    ap: &'a str,
    x: i64,
    y: i64,
    height_mm: i64,
    facing_deg: Option<f64>,
    azimuth_deg: Option<f64>,
    elevation_deg: Option<f64>,
    tx_power_dbm: Option<f64>,
    antenna_gain_dbi: Option<f64>,
    antenna_profile: &'a Option<String>,
}

impl Serialize for ApPlacement {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        ApPlacementSer {
            ap: &self.ap,
            x: m_to_mm(self.x),
            y: m_to_mm(self.y),
            height_mm: m_to_mm(self.height_m),
            facing_deg: self.facing_deg,
            azimuth_deg: self.azimuth_deg,
            elevation_deg: self.elevation_deg,
            tx_power_dbm: self.tx_power_dbm,
            antenna_gain_dbi: self.antenna_gain_dbi,
            antenna_profile: &self.antenna_profile,
        }.serialize(s)
    }
}

#[derive(Deserialize)]
struct ApPlacementWire {
    #[serde(default)]
    ap: String,
    x: f64,
    y: f64,
    #[serde(default)]
    height_mm: Option<f64>,
    #[serde(default)]
    height_m: Option<f64>,
    #[serde(default)]
    facing_deg: Option<f64>,
    #[serde(default)]
    azimuth_deg: Option<f64>,
    #[serde(default)]
    elevation_deg: Option<f64>,
    #[serde(default)]
    tx_power_dbm: Option<f64>,
    #[serde(default)]
    antenna_gain_dbi: Option<f64>,
    #[serde(default)]
    antenna_profile: Option<String>,
}

impl<'de> Deserialize<'de> for ApPlacement {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let p = ApPlacementWire::deserialize(d)?;
        let height_m = p.height_mm.map(mm_to_m).or(p.height_m).unwrap_or(3.0);
        Ok(Self {
            ap: p.ap,
            x: mm_to_m(p.x),
            y: mm_to_m(p.y),
            height_m,
            facing_deg: p.facing_deg,
            azimuth_deg: p.azimuth_deg,
            elevation_deg: p.elevation_deg,
            tx_power_dbm: p.tx_power_dbm,
            antenna_gain_dbi: p.antenna_gain_dbi,
            antenna_profile: p.antenna_profile,
        })
    }
}

#[derive(Debug, Clone)]
pub struct FloorHole {
    pub points: Vec<Point2>,
}

impl Serialize for FloorHole {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        struct W { points: Vec<MmPoint> }
        let w = W { points: self.points.iter().map(|p| (*p).into()).collect() };
        w.serialize(s)
    }
}

#[derive(Deserialize)]
struct PointsWire { #[serde(default)] points: Vec<MmPointWire> }

impl<'de> Deserialize<'de> for FloorHole {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let w = PointsWire::deserialize(d)?;
        Ok(Self { points: w.points.into_iter().map(Point2::from).collect() })
    }
}

/// Named coverage-area boundary drawn on one floorplan. Geometry only: the
/// authoritative area assignment lives in fleet config (`ap.<name>.area`);
/// polygons exist so the UI can derive which APs a region covers.
#[derive(Debug, Clone)]
pub struct AreaPolygon {
    pub area: String,
    pub points: Vec<Point2>,
}

impl Serialize for AreaPolygon {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        struct W<'a> { area: &'a str, points: Vec<MmPoint> }
        W { area: &self.area, points: self.points.iter().map(|p| (*p).into()).collect() }.serialize(s)
    }
}

#[derive(Deserialize)]
struct AreaWire { #[serde(default)] area: String, #[serde(default)] points: Vec<MmPointWire> }

impl<'de> Deserialize<'de> for AreaPolygon {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let w = AreaWire::deserialize(d)?;
        Ok(Self { area: w.area, points: w.points.into_iter().map(Point2::from).collect() })
    }
}

impl AreaPolygon {
    /// Even-odd ray casting; boundary points count as inside.
    #[must_use] pub fn contains(&self, x: f64, y: f64) -> bool {
        let pts = &self.points;
        if pts.len() < 3 {
            return false;
        }
        let mut inside = false;
        let mut j = pts.len() - 1;
        for i in 0..pts.len() {
            let (xi, yi) = (pts[i].x, pts[i].y);
            let (xj, yj) = (pts[j].x, pts[j].y);
            if ((yi > y) != (yj > y))
                && (x < (xj - xi) * (y - yi) / (yj - yi) + xi
                    || (y - yi).abs() < 1e-12 && ((x - xi).signum() == (xj - xi).signum()))
            {
                inside = !inside;
            }
            j = i;
        }
        inside
    }
}

#[derive(Debug, Clone)]
pub struct Floorplan {
    pub floor: String,
    pub site: String,
    /// Vertical openings through this floor slab (atrium/stairwell/lift shaft).
    pub holes: Vec<FloorHole>,
    pub name: String,
    pub width_m: f64,
    pub height_m: f64,
    pub image_svg: Option<String>,
    pub scale_m_per_unit: f64,
    pub scale_source: String,
    pub scale_confidence: f64,
    pub walls: Vec<Wall>,
    pub ap_placements: Vec<ApPlacement>,
    /// Coverage-area polygons drawn on this floor (see [`AreaPolygon`]).
    pub areas: Vec<AreaPolygon>,
    pub default_wall_profile: Option<String>,
    pub default_wall_attenuation_db: f64,
    pub floor_attenuation_db: f64,
    pub z_m: Option<f64>,
}

#[derive(Serialize)]
struct FloorplanSer<'a> {
    floor: &'a str,
    site: &'a str,
    holes: &'a [FloorHole],
    name: &'a str,
    width_mm: i64,
    height_mm: i64,
    image_svg: &'a Option<String>,
    scale_mm_per_unit: f64,
    scale_source: &'a str,
    scale_confidence: f64,
    walls: &'a [Wall],
    ap_placements: &'a [ApPlacement],
    areas: &'a [AreaPolygon],
    default_wall_profile: &'a Option<String>,
    default_wall_attenuation_db: f64,
    floor_attenuation_db: f64,
    z_mm: Option<i64>,
}

impl Serialize for Floorplan {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        FloorplanSer {
            floor: &self.floor,
            site: &self.site,
            holes: &self.holes,
            name: &self.name,
            width_mm: m_to_mm(self.width_m),
            height_mm: m_to_mm(self.height_m),
            image_svg: &self.image_svg,
            scale_mm_per_unit: self.scale_m_per_unit * MM_PER_M,
            scale_source: &self.scale_source,
            scale_confidence: self.scale_confidence,
            walls: &self.walls,
            ap_placements: &self.ap_placements,
            areas: &self.areas,
            default_wall_profile: &self.default_wall_profile,
            default_wall_attenuation_db: self.default_wall_attenuation_db,
            floor_attenuation_db: self.floor_attenuation_db,
            z_mm: self.z_m.map(m_to_mm),
        }.serialize(s)
    }
}

#[derive(Deserialize)]
struct FloorplanMm {
    floor: String,
    #[serde(default)]
    site: String,
    #[serde(default)]
    holes: Vec<FloorHole>,
    #[serde(default)]
    name: String,
    width_mm: f64,
    height_mm: f64,
    #[serde(default)]
    image_svg: Option<String>,
    #[serde(default)]
    scale_mm_per_unit: f64,
    #[serde(default)]
    scale_source: String,
    #[serde(default)]
    scale_confidence: f64,
    #[serde(default)]
    walls: Vec<Wall>,
    #[serde(default)]
    ap_placements: Vec<ApPlacement>,
    #[serde(default)]
    areas: Vec<AreaPolygon>,
    #[serde(default)]
    default_wall_profile: Option<String>,
    #[serde(default)]
    default_wall_attenuation_db: f64,
    #[serde(default)]
    floor_attenuation_db: f64,
    #[serde(default)]
    z_mm: Option<f64>,
}

#[derive(Deserialize)]
struct LegacyPoint2 { x: f64, y: f64 }

impl From<LegacyPoint2> for Point2 {
    fn from(p: LegacyPoint2) -> Self { Self { x: p.x, y: p.y } }
}

#[derive(Deserialize)]
struct LegacyWall {
    id: String,
    start: LegacyPoint2,
    end: LegacyPoint2,
    #[serde(default)]
    profile: Option<String>,
    #[serde(default)]
    attenuation_db: Option<f64>,
}

#[derive(Deserialize)]
struct LegacyFloorHole {
    #[serde(default)]
    points: Vec<LegacyPoint2>,
}

#[derive(Deserialize)]
struct LegacyAreaPolygon {
    #[serde(default)]
    area: String,
    #[serde(default)]
    points: Vec<LegacyPoint2>,
}

#[derive(Deserialize)]
struct LegacyApPlacement {
    #[serde(default)]
    ap: String,
    x: f64,
    y: f64,
    height_m: f64,
    #[serde(default)]
    facing_deg: Option<f64>,
    #[serde(default)]
    azimuth_deg: Option<f64>,
    #[serde(default)]
    elevation_deg: Option<f64>,
    #[serde(default)]
    tx_power_dbm: Option<f64>,
    #[serde(default)]
    antenna_gain_dbi: Option<f64>,
    #[serde(default)]
    antenna_profile: Option<String>,
}

#[derive(Deserialize)]
struct LegacyFloorplan {
    floor: String,
    #[serde(default)]
    site: String,
    #[serde(default)]
    holes: Vec<LegacyFloorHole>,
    #[serde(default)]
    name: String,
    width_m: f64,
    height_m: f64,
    #[serde(default)]
    image_svg: Option<String>,
    #[serde(default)]
    scale_m_per_unit: f64,
    #[serde(default)]
    scale_source: String,
    #[serde(default)]
    scale_confidence: f64,
    #[serde(default)]
    walls: Vec<LegacyWall>,
    #[serde(default)]
    ap_placements: Vec<LegacyApPlacement>,
    #[serde(default)]
    areas: Vec<LegacyAreaPolygon>,
    #[serde(default)]
    default_wall_profile: Option<String>,
    #[serde(default)]
    default_wall_attenuation_db: f64,
    #[serde(default)]
    floor_attenuation_db: f64,
    #[serde(default)]
    z_m: Option<f64>,
}

impl<'de> Deserialize<'de> for Floorplan {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let value = serde_json::Value::deserialize(d)?;
        if value.get("width_mm").is_some() {
            let f: FloorplanMm = serde_json::from_value(value).map_err(D::Error::custom)?;
            return Ok(Floorplan {
                floor: f.floor,
                site: f.site,
                holes: f.holes,
                name: f.name,
                width_m: mm_to_m(f.width_mm),
                height_m: mm_to_m(f.height_mm),
                image_svg: f.image_svg,
                scale_m_per_unit: f.scale_mm_per_unit / MM_PER_M,
                scale_source: f.scale_source,
                scale_confidence: f.scale_confidence,
                walls: f.walls,
                ap_placements: f.ap_placements,
                areas: f.areas,
                default_wall_profile: f.default_wall_profile,
                default_wall_attenuation_db: f.default_wall_attenuation_db,
                floor_attenuation_db: f.floor_attenuation_db,
                z_m: f.z_mm.map(mm_to_m),
            });
        }
        let f: LegacyFloorplan = serde_json::from_value(value).map_err(D::Error::custom)?;
        Ok(Floorplan {
            floor: f.floor,
            site: f.site,
            holes: f.holes.into_iter().map(|h| FloorHole {
                points: h.points.into_iter().map(Point2::from).collect(),
            }).collect(),
            name: f.name,
            width_m: f.width_m,
            height_m: f.height_m,
            image_svg: f.image_svg,
            scale_m_per_unit: f.scale_m_per_unit,
            scale_source: f.scale_source,
            scale_confidence: f.scale_confidence,
            walls: f.walls.into_iter().map(|w| Wall {
                id: w.id,
                start: w.start.into(),
                end: w.end.into(),
                profile: w.profile,
                attenuation_db: w.attenuation_db,
            }).collect(),
            ap_placements: f.ap_placements.into_iter().map(|p| ApPlacement {
                ap: p.ap,
                x: p.x,
                y: p.y,
                height_m: p.height_m,
                facing_deg: p.facing_deg,
                azimuth_deg: p.azimuth_deg,
                elevation_deg: p.elevation_deg,
                tx_power_dbm: p.tx_power_dbm,
                antenna_gain_dbi: p.antenna_gain_dbi,
                antenna_profile: p.antenna_profile,
            }).collect(),
            areas: f.areas.into_iter().map(|a| AreaPolygon {
                area: a.area,
                points: a.points.into_iter().map(Point2::from).collect(),
            }).collect(),
            default_wall_profile: f.default_wall_profile,
            default_wall_attenuation_db: f.default_wall_attenuation_db,
            floor_attenuation_db: f.floor_attenuation_db,
            z_m: f.z_m,
        })
    }
}

impl Floorplan {
    /// # Errors
    ///
    /// Returns an error when the operation fails or input is invalid.
    pub fn validate(&self) -> Result<(), String> {
        if self.floor.trim().is_empty() { return Err("floor id required".into()); }
        if self.site.chars().any(char::is_control) { return Err("invalid floorplan site".into()); }
        if self.holes.len() > 100 { return Err("too many floor holes".into()); }
        for h in &self.holes {
            if h.points.len() < 3 || h.points.len() > 64 {
                return Err("floor hole polygon must have 3..64 points".into());
            }
            for p in &h.points {
                if !p.x.is_finite() || !p.y.is_finite() {
                    return Err("invalid floor hole coordinate".into());
                }
            }
        }
        if self.floor.len() > 80 || !self.floor.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.')) {
            return Err("invalid floor id".into());
        }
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
        if self.areas.len() > 64 { return Err("too many area polygons".into()); }
        for a in &self.areas {
            if a.area.trim().is_empty() || a.area.len() > 128 {
                return Err("area polygon name required".into());
            }
            if !(a.points.len() >= 3 && a.points.len() <= 64) {
                return Err("area polygon must have 3..64 points".into());
            }
            for p in &a.points {
                if !p.x.is_finite() || !p.y.is_finite() {
                    return Err("invalid area polygon coordinate".into());
                }
            }
        }
        let mut seen_area = std::collections::HashSet::new();
        for a in &self.areas {
            if !seen_area.insert(a.area.clone()) {
                return Err(format!("duplicate area polygon '{}'", a.area));
            }
        }
        for a in &self.ap_placements {
            if !a.x.is_finite() || !a.y.is_finite() || !a.height_m.is_finite() {
                return Err("invalid AP placement".into());
            }
            if let Some(name) = &a.antenna_profile {
                let Some(profile) = AntennaProfile::parse(name) else {
                    return Err(format!("unknown antenna profile '{name}'"));
                };
                if profile.is_directional() && a.azimuth_deg.or(a.facing_deg).is_none() {
                    return Err(format!("antenna profile '{}' requires azimuth", profile.as_str()));
                }
            }
            if let Some(f) = a.facing_deg {
                if !(f.is_finite() && (-360.0..=360.0).contains(&f)) {
                    return Err("invalid AP facing_deg".into());
                }
            }
            if let Some(az) = a.azimuth_deg {
                if !(az.is_finite() && (-360.0..=360.0).contains(&az)) {
                    return Err("invalid AP azimuth_deg".into());
                }
            }
            if let Some(el) = a.elevation_deg {
                if !(el.is_finite() && (-90.0..=90.0).contains(&el)) {
                    return Err("invalid AP elevation_deg".into());
                }
            }
        }
        Ok(())
    }
}

#[must_use] pub fn floorplan_key(floor: &str) -> StateKey {
    StateKey::UserField { client: format!("floorplan:{floor}"), field: "config".into() }
}

pub fn load_floorplans(store: &StateStore, at_ms: u64) -> Vec<Floorplan> {
    let mut out = Vec::new();
    for u in store.floorplan_snapshot(at_ms) {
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

/// # Errors
///
/// Returns an error when the operation fails or input is invalid.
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
        "m" => 1.0,
        "mm" => 0.001,
        "cm" => 0.01,
        "km" => 1000.0,
        "ft" | "'" => 0.3048,
        "in" | "\"" => 0.0254,
        "pt" => 0.0254 / 72.0,
        "pc" => 0.0254 / 6.0,
        _ => return None,
    };
    Some(num * factor)
}

fn parse_svg_unitless_px(s: &str) -> Option<f64> {
    let t = s.trim().to_ascii_lowercase();
    let t = t.strip_suffix("px").unwrap_or(&t).trim();
    if t.is_empty() { return None; }
    if t.chars().any(|c| c.is_ascii_alphabetic() || c == '%') { return None; }
    t.parse::<f64>().ok().filter(|v| v.is_finite() && *v > 0.0)
}

fn parse_svg_paint_luminance(input: &str) -> Option<f64> {
    let text = input.trim().to_ascii_lowercase();
    if text.is_empty() || text == "none" || text == "transparent" || text.starts_with("url(") { return None; }
    if let Some(hex) = text.strip_prefix('#') {
        let (red, green, blue) = match hex.len() {
            3 => {
                let channel = |idx: usize| u8::from_str_radix(&hex[idx..=idx].repeat(2), 16).ok().map(|byte_value| f64::from(byte_value) / 255.0);
                (channel(0)?, channel(1)?, channel(2)?)
            }
            6 => {
                let channel = |idx: usize| u8::from_str_radix(&hex[idx..idx+2], 16).ok().map(|byte_value| f64::from(byte_value) / 255.0);
                (channel(0)?, channel(2)?, channel(4)?)
            }
            _ => return None,
        };
        return Some((red + green + blue) / 3.0);
    }
    if let Some(rest) = text.strip_prefix("rgb(").and_then(|red| red.strip_suffix(')')) {
        let vals: Vec<f64> = rest.split(|ch: char| ch == ',' || ch.is_whitespace())
            .filter(|part| !part.is_empty())
            .filter_map(|part| part.trim_end_matches('%').parse::<f64>().ok())
            .map(|byte_value| (byte_value / 255.0).clamp(0.0, 1.0))
            .collect();
        if vals.len() == 3 { return Some((vals[0] + vals[1] + vals[2]) / 3.0); }
    }
    match text.as_str() {
        "black" => Some(0.0),
        "white" => Some(1.0),
        "gray" | "grey" => Some(0.5),
        "dimgray" | "dimgrey" | "darkgray" | "darkgrey" => Some(0.4),
        "silver" | "lightgray" | "lightgrey" => Some(0.75),
        _ => None,
    }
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

fn parse_path_d(path_data: &str) -> Vec<(Point2, Point2)> {
    let mut segs = Vec::new();
    let tokens: Vec<&str> = path_data
        .split(|ch: char| ch.is_whitespace() || ch == ',')
        .filter(|token| !token.is_empty())
        .collect();
    let mut cur = Point2 { x: 0.0, y: 0.0 };
    let mut start = cur;
    let mut idx = 0usize;
    let mut cmd = 'M';
    while idx < tokens.len() {
        let tok = tokens[idx];
        let first = tok.chars().next().unwrap_or(' ');
        if first.is_ascii_alphabetic() {
            cmd = first;
            idx += 1;
            if cmd == 'Z' || cmd == 'z' {
                add_seg(&mut segs, cur, start);
                cur = start;
                continue;
            }
        }
        let next_num = |idx: &mut usize| -> Option<f64> {
            if *idx < tokens.len() {
                if let Ok(value) = tokens[*idx].parse::<f64>() {
                    *idx += 1;
                    return Some(value);
                }
            }
            None
        };
        match cmd {
            'M' | 'm' => {
                let Some(x_coord) = next_num(&mut idx) else { break };
                let Some(y_coord) = next_num(&mut idx) else { break };
                if cmd == 'm' { cur = Point2 { x: cur.x + x_coord, y: cur.y + y_coord }; }
                else { cur = Point2 { x: x_coord, y: y_coord }; }
                start = cur;
                cmd = if cmd == 'm' { 'l' } else { 'L' };
            }
            'L' | 'l' => {
                let Some(x_coord) = next_num(&mut idx) else { break };
                let Some(y_coord) = next_num(&mut idx) else { break };
                let next_point = if cmd == 'l' { Point2 { x: cur.x + x_coord, y: cur.y + y_coord } } else { Point2 { x: x_coord, y: y_coord } };
                add_seg(&mut segs, cur, next_point);
                cur = next_point;
            }
            'H' | 'h' => {
                let Some(x_coord) = next_num(&mut idx) else { break };
                let next_point = Point2 { x: if cmd == 'h' { cur.x + x_coord } else { x_coord }, y: cur.y };
                add_seg(&mut segs, cur, next_point);
                cur = next_point;
            }
            'V' | 'v' => {
                let Some(y_coord) = next_num(&mut idx) else { break };
                let next_point = Point2 { x: cur.x, y: if cmd == 'v' { cur.y + y_coord } else { y_coord } };
                add_seg(&mut segs, cur, next_point);
                cur = next_point;
            }
            'C' | 'c' => {
                let _ = next_num(&mut idx); let _ = next_num(&mut idx);
                let _ = next_num(&mut idx); let _ = next_num(&mut idx);
                let Some(x_coord) = next_num(&mut idx) else { break };
                let Some(y_coord) = next_num(&mut idx) else { break };
                let next_point = if cmd == 'c' { Point2 { x: cur.x + x_coord, y: cur.y + y_coord } } else { Point2 { x: x_coord, y: y_coord } };
                add_seg(&mut segs, cur, next_point);
                cur = next_point;
            }
            'Q' | 'q' | 'S' | 's' | 'T' | 't' => {
                let _ = next_num(&mut idx); let _ = next_num(&mut idx);
                let Some(x_coord) = next_num(&mut idx) else { break };
                let Some(y_coord) = next_num(&mut idx) else { break };
                let next_point = if cmd.is_ascii_lowercase() { Point2 { x: cur.x + x_coord, y: cur.y + y_coord } } else { Point2 { x: x_coord, y: y_coord } };
                add_seg(&mut segs, cur, next_point);
                cur = next_point;
            }
            'A' | 'a' => {
                for _ in 0..5 { let _ = next_num(&mut idx); }
                let Some(x_coord) = next_num(&mut idx) else { break };
                let Some(y_coord) = next_num(&mut idx) else { break };
                let next_point = if cmd == 'a' { Point2 { x: cur.x + x_coord, y: cur.y + y_coord } } else { Point2 { x: x_coord, y: y_coord } };
                add_seg(&mut segs, cur, next_point);
                cur = next_point;
            }
            _ => { idx += 1; }
        }
    }
    segs
}

/// Extract wall geometry while preferring filled architectural wall blocks.
/// Many CAD exports draw walls as dark filled rectangles; use their long-axis
/// centerline as the RF wall segment and ignore light furniture/annotation
/// strokes. If no such wall blocks are present, fall back to line/path tracing.
fn extract_svg_wall_segments(svg: &str, view: (f64, f64, f64, f64)) -> Vec<(Point2, Point2, f64)> {
    let mut filled: Vec<(Point2, Point2, f64)> = Vec::new();
    let mut fallback: Vec<(Point2, Point2)> = Vec::new();
    let mut pos = 0usize;
    let bytes = svg.as_bytes();
    while let Some(rel) = svg[pos..].find('<') {
        let start = pos + rel + 1;
        let Some(end_rel) = svg[start..].find('>') else { break };
        let end = start + end_rel;
        let tag = &svg[start..end];
        if tag.trim_start().starts_with('/') || tag.trim_start().starts_with('?') || tag.trim_start().starts_with('!') {
            pos = end + 1;
            if pos >= bytes.len() { break; }
            continue;
        }
        let name = tag.split_whitespace().next().unwrap_or("").trim_end_matches('/').to_ascii_lowercase();
        match name.as_str() {
            "rect" => {
                if let (Some(x_pos), Some(y_pos), Some(width), Some(height)) = (
                    parse_f(attr(tag, "x")).or(Some(0.0)), parse_f(attr(tag, "y")).or(Some(0.0)),
                    parse_f(attr(tag, "width")), parse_f(attr(tag, "height")),
                ) {
                    if width > 0.0 && height > 0.0 {
                        let fill_lum = match attr(tag, "fill") {
                            None => Some(0.0), // SVG default fill is black
                            Some(attr_value) => parse_svg_paint_luminance(&attr_value),
                        };
                        let stroke_lum = attr(tag, "stroke").and_then(|attr_value| parse_svg_paint_luminance(&attr_value));
                        let is_background = width >= view.2 * 0.98 && height >= view.3 * 0.98
                            && fill_lum.is_some_and(|lum| lum > 0.85) && stroke_lum.is_none();
                        if !is_background {
                            if let Some(lum) = fill_lum {
                                if lum < 0.45 {
                                    let (p_first, p_second) = if width >= height {
                                        (Point2 { x: x_pos, y: y_pos + height / 2.0 }, Point2 { x: x_pos + width, y: y_pos + height / 2.0 })
                                    } else {
                                        (Point2 { x: x_pos + width / 2.0, y: y_pos }, Point2 { x: x_pos + width / 2.0, y: y_pos + height })
                                    };
                                    let dx = p_first.x - p_second.x; let dy = p_first.y - p_second.y;
                                    if dx * dx + dy * dy > 1e-9 {
                                        filled.push((p_first, p_second, width.min(height)));
                                    }
                                    pos = end + 1;
                                    if pos >= bytes.len() { break; }
                                    continue;
                                }
                            }
                            if let Some(lum) = stroke_lum {
                                if lum < 0.45 {
                                    let p_first = Point2 { x: x_pos, y: y_pos };
                                    let p_second = Point2 { x: x_pos + width, y: y_pos };
                                    let p_third = Point2 { x: x_pos + width, y: y_pos + height };
                                    let p_fourth = Point2 { x: x_pos, y: y_pos + height };
                                    add_seg(&mut fallback, p_first, p_second);
                                    add_seg(&mut fallback, p_second, p_third);
                                    add_seg(&mut fallback, p_third, p_fourth);
                                    add_seg(&mut fallback, p_fourth, p_first);
                                }
                            }
                        }
                    }
                }
            }
            "line" => {
                if let (Some(x1), Some(y1), Some(x2), Some(y2)) = (
                    parse_f(attr(tag, "x1")), parse_f(attr(tag, "y1")),
                    parse_f(attr(tag, "x2")), parse_f(attr(tag, "y2")),
                ) {
                    add_seg(&mut fallback, Point2 { x: x1, y: y1 }, Point2 { x: x2, y: y2 });
                }
            }
            "polyline" | "polygon" => {
                let pts = parse_svg_points_attr(tag);
                for width in pts.windows(2) { add_seg(&mut fallback, width[0], width[1]); }
                if name == "polygon" && pts.len() > 2 {
                    add_seg(&mut fallback, pts[pts.len() - 1], pts[0]);
                }
            }
            "path" => {
                if let Some(path_data) = attr(tag, "d") { fallback.extend(parse_path_d(&path_data)); }
            }
            _ => {}
        }
        pos = end + 1;
        if pos >= bytes.len() { break; }
    }
    if filled.len() >= 3 {
        // Keep each architectural wall panel distinct (assembly/thickness
        // transitions are meaningful), without merging collinear segments.
        filled
    } else {
        let mut combined: Vec<(Point2, Point2)> = fallback;
        combined.extend(filled.into_iter().map(|(p_first, p_second, _)| (p_first, p_second)));
        merge_collinear_segments(combined).into_iter().map(|(p_first, p_second)| (p_first, p_second, 0.0)).collect()
    }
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
        for g in &mut groups {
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
        let (mut pmin, mut pmax) = (g[0].0, g[0].1);
        let dir = (g[0].1.x - g[0].0.x, g[0].1.y - g[0].0.y);
        let dl = (dir.0 * dir.0 + dir.1 * dir.1).sqrt();
        for (a, b) in &g {
            for p in [*a, *b] {
                let t = ((p.x - g[0].0.x) * dir.0 + (p.y - g[0].0.y) * dir.1) / dl;
                if t < min_t { min_t = t; pmin = p; }
                if t > max_t { max_t = t; pmax = p; }
            }
        }
        add_seg(&mut out, pmin, pmax);
    }
    out
}

/// Estimate a starting wall assembly from drawn thickness and whether the
/// segment lies on the building perimeter. This is intentionally a heuristic
/// for the first import pass; operators can override every wall.
fn guess_wall_profile(thickness_m: f64, exterior: bool) -> Option<String> {
    if thickness_m <= 0.0 { return None; }
    if thickness_m <= 0.04 {
        Some(if exterior { "low_e_glazing" } else { "glass" }.to_string())
    } else if thickness_m <= 0.15 {
        Some(if exterior { "low_e_glazing" } else { "metalstud_rockwool_gypsum" }.to_string())
    } else if exterior {
        Some("brick".to_string())
    } else {
        Some("concrete".to_string())
    }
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
/// # Errors
///
/// Returns an error when the operation fails or input is invalid.
pub fn trace_svg(svg: &str, explicit_scale: Option<f64>, explicit_width_m: Option<f64>, explicit_height_m: Option<f64>) -> Result<SvgTrace, String> {
    let vb = find_svg_viewbox(svg);
    let (view_min_x, view_min_y, view_w, view_h) = if let Some(v) = vb {
        (v.0, v.1, v.2, v.3)
    } else {
        let w = attr(svg, "width").and_then(|s| parse_svg_unitless_px(&s)).unwrap_or(0.0);
        let h = attr(svg, "height").and_then(|s| parse_svg_unitless_px(&s)).unwrap_or(0.0);
        (0.0, 0.0, w, h)
    };
    let segs = extract_svg_wall_segments(svg, (view_min_x, view_min_y, view_w, view_h));
    let mut min_x = f64::INFINITY; let mut min_y = f64::INFINITY;
    let mut max_x = f64::NEG_INFINITY; let mut max_y = f64::NEG_INFINITY;
    for (a, b, _) in &segs {
        for p in [a, b] {
            min_x = min_x.min(p.x); max_x = max_x.max(p.x);
            min_y = min_y.min(p.y); max_y = max_y.max(p.y);
        }
    }
    let unit_w = if max_x.is_finite() && max_x > min_x { max_x - min_x } else { view_w };
    let unit_h = if max_y.is_finite() && max_y > min_y { max_y - min_y } else { view_h };
    let mut warnings = Vec::new();
    let (scale, source, confidence) = if let Some(s) = explicit_scale.filter(|s| *s > 0.0 && s.is_finite()) {
        (s, "explicit".to_string(), 1.0)
    } else if let Some(w_m) = explicit_width_m.filter(|v| *v > 0.0) {
        let denom = if view_w > 0.0 { view_w } else { unit_w };
        if denom > 0.0 { (w_m / denom, "explicit_width".to_string(), 1.0) }
        else { (0.02, "assumed".to_string(), 0.1) }
    } else if let Some(h_m) = explicit_height_m.filter(|v| *v > 0.0) {
        let denom = if view_h > 0.0 { view_h } else { unit_h };
        if denom > 0.0 { (h_m / denom, "explicit_height".to_string(), 1.0) }
        else { (0.02, "assumed".to_string(), 0.1) }
    } else {
        let svg_w_m = attr(svg, "width").and_then(|s| parse_svg_length_m(&s));
        let svg_h_m = attr(svg, "height").and_then(|s| parse_svg_length_m(&s));
        let px_w = attr(svg, "width").and_then(|s| parse_svg_unitless_px(&s));
        let px_h = attr(svg, "height").and_then(|s| parse_svg_unitless_px(&s));
        if let Some(w_m) = svg_w_m {
            let denom = if view_w > 0.0 { view_w } else { unit_w };
            if denom > 0.0 { (w_m / denom, "svg_units".to_string(), 0.95) }
            else { (0.02, "assumed".to_string(), 0.1) }
        } else if let Some(h_m) = svg_h_m {
            let denom = if view_h > 0.0 { view_h } else { unit_h };
            if denom > 0.0 { (h_m / denom, "svg_units".to_string(), 0.95) }
            else { (0.02, "assumed".to_string(), 0.1) }
        } else if vb.is_some() && (px_w.is_some() || px_h.is_some()) {
            // Unitless SVG dimensions are pixels. CAD floorplan exports use a
            // 10 mm/px sheet convention; keep the full sheet instead of
            // interpreting 3200 px as 3200 metres.
            let width_m = px_w.map(|p| p * 0.01).or_else(|| px_h.map(|p| p * 0.01 * view_w / view_h.max(1e-9))).unwrap_or(0.0);
            let denom = if view_w > 0.0 { view_w } else { unit_w };
            if width_m > 0.0 && denom > 0.0 {
                warnings.push("unitless SVG size assumed at 10 mm/px; calibrate scale if needed".into());
                (width_m / denom, "svg_px_10mm".to_string(), 0.5)
            } else { (0.02, "assumed".to_string(), 0.1) }
        } else if vb.is_some() {
            warnings.push("SVG has no physical units; assuming viewBox units are millimetres".into());
            (0.001, "svg_viewbox_mm".to_string(), 0.4)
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
    let width_m = explicit_width_m.unwrap_or(if view_w > 0.0 { view_w * scale } else { unit_w * scale });
    let height_m = explicit_height_m.unwrap_or(if view_h > 0.0 { view_h * scale } else { unit_h * scale });
    if width_m <= 0.0 || height_m <= 0.0 {
        return Err("could not determine floorplan dimensions".into());
    }
    let origin_x = if vb.is_some() { view_min_x } else if min_x.is_finite() { min_x } else { 0.0 };
    let origin_y = if vb.is_some() { view_min_y } else if min_y.is_finite() { min_y } else { 0.0 };
    let mut walls = Vec::new();
    let mut thicknesses = Vec::new();
    let mut wall_min_x = f64::INFINITY; let mut wall_min_y = f64::INFINITY;
    let mut wall_max_x = f64::NEG_INFINITY; let mut wall_max_y = f64::NEG_INFINITY;
    for (idx, (a, b, thickness_units)) in segs.into_iter().enumerate() {
        let start = Point2 { x: (a.x - origin_x) * scale, y: (a.y - origin_y) * scale };
        let end = Point2 { x: (b.x - origin_x) * scale, y: (b.y - origin_y) * scale };
        for p in [&start, &end] {
            wall_min_x = wall_min_x.min(p.x); wall_max_x = wall_max_x.max(p.x);
            wall_min_y = wall_min_y.min(p.y); wall_max_y = wall_max_y.max(p.y);
        }
        walls.push(Wall { id: format!("w{}", idx + 1), start, end, profile: None, attenuation_db: None });
        thicknesses.push(thickness_units * scale);
    }
    let span = (wall_max_x - wall_min_x).max(wall_max_y - wall_min_y);
    let tol = span * 0.02;
    for (w, thickness_m) in walls.iter_mut().zip(thicknesses.into_iter()) {
        let near = |v: f64, lo: f64, hi: f64| v <= lo + tol || v >= hi - tol;
        let horizontal = (w.end.x - w.start.x).abs() >= (w.end.y - w.start.y).abs();
        // A perimeter wall runs along an outer edge; a wall merely touching the
        // perimeter at one end (e.g. a shaft wall starting at the façade) is interior.
        let exterior = if horizontal {
            near(w.start.y, wall_min_y, wall_max_y) && near(w.end.y, wall_min_y, wall_max_y)
        } else {
            near(w.start.x, wall_min_x, wall_max_x) && near(w.end.x, wall_min_x, wall_max_x)
        };
        w.profile = guess_wall_profile(thickness_m, exterior);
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

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct PlannedRadio {
    #[serde(default)]
    pub band: String,
    #[serde(default)]
    pub htmode: Option<String>,
    #[serde(default)]
    pub channel: Option<u32>,
    #[serde(default)]
    pub tx_power_dbm: Option<f64>,
    #[serde(default)]
    pub antenna_gain_dbi: Option<f64>,
    #[serde(default)]
    pub country: Option<String>,
    #[serde(default)]
    pub allowed_channels: Vec<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct PlannedAp {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub model: Option<String>,
    /// AP group(s) whose SSIDs, allowed channels and site/country apply.
    #[serde(default)]
    pub groups: Vec<String>,
    #[serde(default)]
    pub radios: Vec<PlannedRadio>,
}

/// # Errors
///
/// Returns an error when the operation fails or input is invalid.
pub fn validate_planned_ap(ap: &PlannedAp) -> Result<(), String> {
    if ap.name.trim().is_empty() { return Err("planned AP name required".into()); }
    if ap.radios.is_empty() { return Err("planned AP requires at least one radio".into()); }
    if ap.groups.is_empty() { return Err("planned AP requires an ap-group".into()); }
    let mut bands = std::collections::HashSet::new();
    for r in &ap.radios {
        if !matches!(r.band.as_str(), "2g" | "5g" | "6g") {
            return Err(format!("planned AP '{}': invalid band '{}'", ap.name, r.band));
        }
        if !bands.insert(r.band.clone()) {
            return Err(format!("planned AP '{}': duplicate band '{}'", ap.name, r.band));
        }
        if let Some(hm) = &r.htmode {
            let valid = ["HT", "VHT", "HE", "EHT"].iter().any(|p| hm.starts_with(p));
            if !valid { return Err(format!("planned AP '{}': invalid htmode '{}'", ap.name, hm)); }
        }
        if let Some(tp) = r.tx_power_dbm {
            if !(0.0..=33.0).contains(&tp) {
                return Err(format!("planned AP '{}': txpower {tp} out of range (0..33 dBm)", ap.name));
            }
        }
        if let Some(g) = r.antenna_gain_dbi {
            if !(-10.0..=30.0).contains(&g) {
                return Err(format!("planned AP '{}': antenna gain {g} out of range", ap.name));
            }
        }
        if let Some(ch) = r.channel {
            validate_channel_for_width(&r.band, r.htmode.as_deref(), r.country.as_deref(), ch)
                .map_err(|e| format!("planned AP '{}': {e}", ap.name))?;
        }
        for ch in &r.allowed_channels {
            if !valid_channel_number(&r.band, *ch) {
                return Err(format!("planned AP '{}': invalid allowed channel {ch} for band {}", ap.name, r.band));
            }
        }
        if let Some(c) = &r.country {
            if c.trim().is_empty() {
                return Err(format!("planned AP '{}': country must not be empty", ap.name));
            }
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApRfInput {
    pub ap: String,
    pub floor: String,
    pub x: f64,
    pub y: f64,
    pub height_m: f64,
    #[serde(default)]
    pub azimuth_deg: Option<f64>,
    #[serde(default)]
    pub elevation_deg: Option<f64>,
    pub tx_power_dbm: f64,
    #[serde(default = "default_gain")]
    pub antenna_gain_dbi: f64,
    #[serde(default)]
    pub antenna_profile: Option<String>,
    pub band: String,
    #[serde(default)]
    pub channel: Option<u32>,
    #[serde(default)]
    pub htmode: Option<String>,
    #[serde(default)]
    pub country: Option<String>,
    #[serde(default)]
    pub allowed_channels: Vec<u32>,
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
    /// Numerical field model used for the per-floor solve.
    pub method: String,
    /// Total `BiCGSTAB` iterations across all AP solves.
    pub solver_iterations: usize,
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

fn point_in_polygon(x: f64, y: f64, pts: &[Point2]) -> bool {
    if pts.len() < 3 { return false; }
    let mut inside = false;
    let mut j = pts.len() - 1;
    for i in 0..pts.len() {
        let (xi, yi) = (pts[i].x, pts[i].y);
        let (xj, yj) = (pts[j].x, pts[j].y);
        let intersect = ((yi > y) != (yj > y))
            && (x < (xj - xi) * (y - yi) / (yj - yi + 1e-18) + xi);
        if intersect { inside = !inside; }
        j = i;
    }
    inside
}

fn floor_in_hole(fp: &Floorplan, x: f64, y: f64) -> bool {
    fp.holes.iter().any(|h| point_in_polygon(x, y, &h.points))
}

/// Attenuation for the vertical path between two floors at (x,y). Counts
/// floor slabs (not metres), and skips a slab where that floor has an opening
/// (atrium/stairwell) at the point.
fn inter_floor_loss_db(floorplans: &[Floorplan], source: &Floorplan, target: &Floorplan, x: f64, y: f64) -> f64 {
    if source.floor == target.floor { return 0.0; }
    let mut ordered: Vec<&Floorplan> = floorplans.iter().collect();
    ordered.sort_by(|a, b| floor_number(a).partial_cmp(&floor_number(b)).unwrap_or(std::cmp::Ordering::Equal));
    let Some(si) = ordered.iter().position(|f| f.floor == source.floor) else { return 0.0; };
    let Some(ti) = ordered.iter().position(|f| f.floor == target.floor) else { return 0.0; };
    if si == ti { return 0.0; }
    let (lo, hi) = if si < ti { (si + 1, ti) } else { (ti + 1, si) };
    let mut loss = 0.0;
    for slab in ordered.iter().take(hi + 1).skip(lo) {
        if floor_in_hole(slab, x, y) { continue; }
        loss += slab.floor_attenuation_db.max(0.0);
    }
    loss
}

pub(crate) fn floor_number(fp: &Floorplan) -> f64 {
    if let Some(z) = fp.z_m { return z; }
    let digits: String = fp.floor.chars().rev().take_while(char::is_ascii_digit).collect::<String>().chars().rev().collect();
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

fn wall_loss_db(wall: &Wall, fp: &Floorplan, profiles: &HashMap<String, WallProfile, impl std::hash::BuildHasher>, materials: &HashMap<String, Material, impl std::hash::BuildHasher>, freq_hz: f64) -> f64 {
    if let Some(db) = wall.attenuation_db { return db; }
    let pname = wall.profile.as_deref().or(fp.default_wall_profile.as_deref());
    if let Some(name) = pname {
        if let Some(profile) = profiles.get(name) {
            return wall_response(profile, materials, freq_hz).attenuation_db;
        }
    }
    fp.default_wall_attenuation_db.max(0.0)
}

/// Total wall attenuation (dB) along a straight path between two points on
/// the same floor, using the floorplan wall geometry and material profiles.
#[must_use] pub fn path_wall_loss_db(
    fp: &Floorplan,
    profiles: &HashMap<String, WallProfile, impl std::hash::BuildHasher>,
    materials: &HashMap<String, Material, impl std::hash::BuildHasher>,
    from: Point2,
    to: Point2,
    freq_hz: f64,
) -> f64 {
    let mut loss = 0.0;
    for w in &fp.walls {
        if segment_intersect(from, to, w.start, w.end) {
            loss += wall_loss_db(w, fp, profiles, materials, freq_hz);
        }
    }
    loss.max(0.0)
}

fn facing_penalty(
    profile: Option<&str>, azimuth_deg: Option<f64>, elevation_deg: Option<f64>,
    dx: f64, dy: f64, dz: f64,
) -> f64 {
    if let Some(profile) = profile.and_then(AntennaProfile::parse) {
        return profile.pattern_loss_db(azimuth_deg, elevation_deg, dx, dy, dz);
    }
    // Legacy behaviour for placements without a named profile.
    let Some(az) = azimuth_deg else { return 0.0; };
    let elev = elevation_deg.unwrap_or(-90.0);
    // Ceiling-mounted omni: straight down, no horizontal pattern loss.
    if elev <= -89.5 { return 0.0; }
    // 0 degrees = north (-y), clockwise positive; elevation -90 = down.
    let azr = az.to_radians();
    let elr = elev.to_radians();
    let bx = azr.sin() * elr.cos();
    let by = -azr.cos() * elr.cos();
    let bz = elr.sin();
    let len = (dx * dx + dy * dy + dz * dz).sqrt();
    if len < 1e-9 { return 0.0; }
    let dot = ((dx * bx + dy * by + dz * bz) / len).clamp(-1.0, 1.0);
    10.0 * (1.0 - dot)
}

fn fspl_db(distance_m: f64, freq_hz: f64) -> f64 {
    let d = distance_m.max(0.5);
    let f_mhz = freq_hz / 1e6;
    20.0 * d.log10() + 20.0 * f_mhz.log10() - 27.55
}


// ---------------------------------------------------------------------------
// 2D frequency-domain Helmholtz solver (per floor)
// ---------------------------------------------------------------------------

fn complex_material_n(mat: &Material, freq_hz: f64) -> Cx {
    let omega = 2.0 * PI * freq_hz;
    let k0 = omega / C0;
    if let (Some(a), Some(b), Some(c), Some(d)) =
        (mat.permittivity_a, mat.permittivity_b, mat.conductivity_c, mat.conductivity_d)
    {
        let f_ghz = (freq_hz / 1e9).max(1e-9);
        let eps_r = a * f_ghz.powf(b);
        let sigma = c * f_ghz.powf(d);
        let eps = Cx::new(eps_r.max(0.5), -sigma / (omega * EPS0));
        return eps.sqrt();
    }
    if let (Some(n), Some(alpha)) = (mat.refractive_index, mat.absorption_coefficient_np_per_m) {
        let kappa = alpha / (2.0 * k0);
        let base = Cx::new(n, -kappa);
        if mat.conductivity_s_per_m > 0.0 {
            // Add bulk conductivity loss as an imaginary permittivity term.
            let eps_im = mat.conductivity_s_per_m / (omega * EPS0);
            let eps = Cx::new(n * n - kappa * kappa, -2.0 * n * kappa - eps_im);
            return eps.sqrt();
        }
        return base;
    }
    let er = mat.epsilon_r.unwrap_or(1.0);
    let lt = mat.loss_tangent.unwrap_or(0.0);
    let eps_im = er * lt + mat.conductivity_s_per_m / (omega * EPS0);
    Cx::new(er, -eps_im).sqrt()
}

/// Excess complex refractive index per unit cell thickness contributed by a
/// wall profile, scaled so the integrated optical path/attenuation across a
/// cell equals the sum of its material layers.
fn wall_excess_index(
    wall: &Wall,
    fp: &Floorplan,
    profiles: &HashMap<String, WallProfile, impl std::hash::BuildHasher>,
    materials: &HashMap<String, Material, impl std::hash::BuildHasher>,
    freq_solve_hz: f64,
    freq_actual_hz: f64,
    h: f64,
) -> Cx {
    let k0_solve = 2.0 * PI * freq_solve_hz / C0;
    let attenuation_to_imag = |db: f64| -> f64 {
        if db <= 0.0 { 0.0 } else { db * 10.0f64.ln() / (20.0 * k0_solve * h) }
    };
    if let Some(db) = wall.attenuation_db {
        return Cx::new(0.0, -attenuation_to_imag(db));
    }
    let default_loss = || {
        let db = fp.default_wall_attenuation_db.max(0.0);
        Cx::new(0.0, -attenuation_to_imag(db))
    };
    let pname = wall.profile.as_deref().or(fp.default_wall_profile.as_deref());
    let Some(name) = pname else { return default_loss() };
    let Some(profile) = profiles.get(name) else { return default_loss() };
    // Real refractive-index excess from the layer stack at the actual band,
    // while the imaginary part is set from the full TMM power attenuation so
    // thin conductive/glass layers attenuate correctly on the grid.
    let mut real_excess = 0.0;
    let paths: Vec<(f64, &[WallLayer])> = if profile.parallel_paths.is_empty() {
        vec![(1.0, profile.layers.as_slice())]
    } else {
        profile.parallel_paths.iter().map(|p| (p.fraction, p.layers.as_slice())).collect()
    };
    for (fraction, layers) in paths {
        for layer in layers {
            let Some(mat) = materials.get(&layer.material) else { continue };
            if layer.thickness_m <= 0.0 { continue; }
            let n = complex_material_n(mat, freq_actual_hz);
            real_excess += fraction * (n.re - 1.0) * layer.thickness_m / h;
        }
    }
    let att_db = wall_response(profile, materials, freq_actual_hz).attenuation_db;
    Cx::new(real_excess, -attenuation_to_imag(att_db))
}

fn point_segment_distance(px: f64, py: f64, a: Point2, b: Point2) -> f64 {
    let vx = b.x - a.x;
    let vy = b.y - a.y;
    let wx = px - a.x;
    let wy = py - a.y;
    let len2 = vx * vx + vy * vy;
    if len2 <= 1e-12 {
        return (wx * wx + wy * wy).sqrt();
    }
    let t = ((wx * vx + wy * vy) / len2).clamp(0.0, 1.0);
    let cx = a.x + t * vx;
    let cy = a.y + t * vy;
    ((px - cx) * (px - cx) + (py - cy) * (py - cy)).sqrt()
}

fn build_eps_grid(
    cols: usize,
    rows: usize,
    h: f64,
    freq_solve_hz: f64,
    freq_actual_hz: f64,
    fp: &Floorplan,
    profiles: &HashMap<String, WallProfile, impl std::hash::BuildHasher>,
    materials: &HashMap<String, Material, impl std::hash::BuildHasher>,
    include_walls: bool,
) -> Vec<Cx> {
    let k0 = 2.0 * PI * freq_solve_hz / C0;
    let mut eps = vec![Cx::new(1.0, 0.0); cols * rows];
    if include_walls {
        for row in 0..rows {
            for col in 0..cols {
                let cx = (col as f64 + 0.5) * h;
                let cy = (row as f64 + 0.5) * h;
                let mut n_cell = Cx::new(1.0, 0.0);
                for w in &fp.walls {
                    if point_segment_distance(cx, cy, w.start, w.end) <= h * 0.75 {
                        n_cell = n_cell.add(wall_excess_index(w, fp, profiles, materials, freq_solve_hz, freq_actual_hz, h));
                    }
                }
                eps[row * cols + col] = n_cell.mul(n_cell);
            }
        }
    }
    // Absorbing sponge layer at the domain boundary (damps outgoing waves).
    for row in 0..rows {
        for col in 0..cols {
            let edge = col.min(cols.saturating_sub(1).saturating_sub(col))
                .min(row.min(rows.saturating_sub(1).saturating_sub(row)));
            if edge < 4 {
                let d = ((4 - edge) as f64 / 4.0) * 0.8;
                let idx = row * cols + col;
                eps[idx] = eps[idx].mul(Cx::new(1.0, -d));
            }
        }
    }
    let _ = k0;
    eps
}

/// Solve (∇² + k0² ε) E = source on a 2D finite-difference grid using
/// `BiCGSTAB` with a Jacobi preconditioner. Returns (field, iterations).
/// Time-domain FDTD coverage for one AP. The walls and free-space fields are
/// advanced together with the same source; their time-averaged energy ratio
/// gives the excess propagation loss from reflections, diffraction and
/// absorption. The source amplitude cancels in the ratio.
fn fdtd_signals_for_ap(
    wave: &WaveGrid,
    source: usize,
    ap: &ApRfInput,
    freq_hz: f64,
) -> Result<(Vec<f64>, usize), String> {
    let n = wave.cols * wave.rows;
    if source >= n || wave.n2.len() != n || wave.free_n2.len() != n {
        return Err("invalid FDTD grid/source".into());
    }
    let c0 = C0 / 1e9;
    let c2 = (c0 * wave.dt_ns / wave.step_m).powi(2);
    let coeff_w: Vec<f64> = wave.n2.iter().map(|v| c2 / f64::from(*v).max(0.25)).collect();
    let coeff_f: Vec<f64> = wave.free_n2.iter().map(|v| c2 / f64::from(*v).max(0.25)).collect();
    let damp_w: Vec<f64> = wave.damping.iter().map(|v| f64::from(*v).clamp(0.02, 1.0)).collect();
    let damp_f: Vec<f64> = wave.free_damping.iter().map(|v| f64::from(*v).clamp(0.02, 1.0)).collect();
    let omega = wave.omega_rad_per_ns;
    let tau = if omega > 1e-9 { 2.0 * PI / omega } else { 1.0 };
    let alpha = 1.0 - (-wave.dt_ns / tau).exp();
    let mut ew = vec![0.0f64; n]; let mut pw = vec![0.0f64; n]; let mut nw = vec![0.0f64; n];
    let mut ef = vec![0.0f64; n]; let mut pf = vec![0.0f64; n]; let mut nf = vec![0.0f64; n];
    let mut ew_avg = vec![0.0f64; n]; let mut ef_avg = vec![0.0f64; n];
    let cols = wave.cols; let rows = wave.rows;
    for step in 0..wave.max_steps {
        let t = step as f64 * wave.dt_ns;
        let ramp = (t / 2.0).min(1.0);
        let src_amp = 0.5 * c2 * (omega * t).sin() * ramp;
        for r in 0..rows {
            for c in 0..cols {
                let i = r * cols + c;
                let mut lapw = -4.0 * ew[i];
                let mut lapf = -4.0 * ef[i];
                if c > 0 { lapw += ew[i - 1]; lapf += ef[i - 1]; }
                if c + 1 < cols { lapw += ew[i + 1]; lapf += ef[i + 1]; }
                if r > 0 { lapw += ew[i - cols]; lapf += ef[i - cols]; }
                if r + 1 < rows { lapw += ew[i + cols]; lapf += ef[i + cols]; }
                let mut vw = (2.0 * ew[i] - pw[i] + coeff_w[i] * lapw) * damp_w[i];
                let mut vf = (2.0 * ef[i] - pf[i] + coeff_f[i] * lapf) * damp_f[i];
                if i == source { vw += src_amp; vf += src_amp; }
                nw[i] = vw; nf[i] = vf;
            }
        }
        std::mem::swap(&mut pw, &mut ew); std::mem::swap(&mut ew, &mut nw);
        std::mem::swap(&mut pf, &mut ef); std::mem::swap(&mut ef, &mut nf);
        for i in 0..n {
            ew_avg[i] += (ew[i] * ew[i] - ew_avg[i]) * alpha;
            ef_avg[i] += (ef[i] * ef[i] - ef_avg[i]) * alpha;
        }
    }
    let eirp = ap.tx_power_dbm + ap.antenna_gain_dbi;
    let mut signals = vec![f64::NEG_INFINITY; n];
    for r in 0..rows {
        for c in 0..cols {
            let idx = r * cols + c;
            let ratio = (ew_avg[idx].max(1e-30) / ef_avg[idx].max(1e-30)).sqrt().max(1e-6);
            let excess_loss = (-20.0 * ratio.log10()).clamp(-6.0, 120.0);
            let px = (c as f64 + 0.5) * wave.step_m;
            let py = (r as f64 + 0.5) * wave.step_m;
            let dx = px - ap.x; let dy = py - ap.y;
            let planar = (dx * dx + dy * dy).sqrt();
            let dz = ap.height_m - 1.0;
            let dist = (planar * planar + dz * dz).sqrt().max(0.5);
            signals[idx] = eirp - fspl_db(dist, freq_hz)
                - facing_penalty(ap.antenna_profile.as_deref(), ap.azimuth_deg, ap.elevation_deg, dx, dy, dz)
                - excess_loss;
        }
    }
    Ok((signals, wave.max_steps))
}

/// # Errors
///
/// Returns an error when the operation fails or input is invalid.
pub fn simulate(
    floor: &str,
    band: &str,
    step_m: f64,
    floorplans: &[Floorplan],
    profiles: &HashMap<String, WallProfile, impl std::hash::BuildHasher>,
    materials: &HashMap<String, Material, impl std::hash::BuildHasher>,
    aps: &[ApRfInput],
    threshold_dbm: f64,
) -> Result<RfSimulation, String> {
    simulate_with_filter(floor, band, step_m, floorplans, profiles, materials, aps, threshold_dbm, None)
}

/// Simulate a floor and optionally restrict the field to a single AP, which is
/// useful for inspecting the damped 2D Helmholtz field of one transmitter.
/// # Errors
///
/// Returns an error when the operation fails or input is invalid.
pub fn simulate_with_filter(
    floor: &str,
    band: &str,
    step_m: f64,
    floorplans: &[Floorplan],
    profiles: &HashMap<String, WallProfile, impl std::hash::BuildHasher>,
    materials: &HashMap<String, Material, impl std::hash::BuildHasher>,
    aps: &[ApRfInput],
    threshold_dbm: f64,
    ap_filter: Option<&str>,
) -> Result<RfSimulation, String> {
    let freq_hz = band_frequency_hz(band).ok_or_else(|| format!("unknown band '{band}'"))?;
    let fp = floorplans.iter().find(|f| f.floor == floor).ok_or_else(|| format!("unknown floor '{floor}'"))?;
    // Clamp the cell size upward if needed so the grid always covers the whole
    // floorplan and stays within the interactive solver budget.
    let min_step = (fp.width_m * fp.height_m / 19_000.0).sqrt()
        .max(fp.width_m / 200.0)
        .max(fp.height_m / 200.0);
    let step = step_m.clamp(0.25, 20.0).max(min_step);
    let cols = ((fp.width_m / step).ceil() as usize).clamp(1, 200);
    let rows = ((fp.height_m / step).ceil() as usize).clamp(1, 200);
    if cols * rows > 20_000 { return Err("simulation grid too large".into()); }
    let floor_aps: Vec<&ApRfInput> = aps.iter()
        .filter(|a| a.floor == floor && a.band == band && ap_filter.is_none_or(|f| a.ap == f))
        .collect();
    let mut points = Vec::with_capacity(cols * rows);
    let mut blind = 0usize;
    let mut covered = 0usize;
    let mut per_ap_stats: HashMap<String, (usize, f64, f64)> = HashMap::new();
    for ap in &floor_aps {
        per_ap_stats.insert(ap.ap.clone(), (0, f64::INFINITY, 0.0));
    }
    // Solve the 2D Helmholtz field once per AP on this floor. The free-space
    // solve is the reference; the wall-grid solve captures refraction,
    // reflection, shadowing and diffraction around wall ends.
    let wave = build_wave_grid(floor, band, step_m, floorplans, profiles, materials, aps, ap_filter)?;
    let mut ap_fields: HashMap<String, Vec<f64>> = HashMap::new();
    let mut solver_iterations = 0usize;
    for (idx, ap) in floor_aps.iter().enumerate() {
        let source = wave.sources.get(idx).copied().ok_or("missing FDTD source for AP")?;
        let (signals, iters) = fdtd_signals_for_ap(&wave, source, ap, freq_hz)?;
        solver_iterations += iters;
        ap_fields.insert(ap.ap.clone(), signals);
    }
    for row in 0..rows {
        for col in 0..cols {
            let px = (col as f64 + 0.5) * step;
            let py = (row as f64 + 0.5) * step;
            let mut best: Option<(String, f64)> = None;
            let mut second: Option<(String, f64)> = None;
            let idx = row * cols + col;
            for ap in aps.iter().filter(|a| a.band == band && ap_filter.is_none_or(|f| a.ap == f)) {
                let sig = if let Some(field) = ap_fields.get(&ap.ap) {
                    field[idx]
                } else {
                    // Cross-floor AP: 2D Helmholtz is per floor; apply FSPL and
                    // the configured inter-floor attenuation.
                    let dx = px - ap.x;
                    let dy = py - ap.y;
                    let planar = (dx * dx + dy * dy).sqrt();
                    let dz = ap.height_m - 1.0;
                    let dist = (planar * planar + dz * dz).sqrt().max(0.5);
                    let mut loss = fspl_db(dist, freq_hz) + facing_penalty(ap.antenna_profile.as_deref(), ap.azimuth_deg, ap.elevation_deg, dx, dy, dz);
                    if let Some(other_fp) = floorplans.iter().find(|f| f.floor == ap.floor) {
                        loss += inter_floor_loss_db(floorplans, other_fp, fp, px, py);
                    }
                    ap.tx_power_dbm + ap.antenna_gain_dbi - loss
                };
                if best.as_ref().is_none_or(|(_, s)| sig > *s) {
                    second = best.take();
                    best = Some((ap.ap.clone(), sig));
                } else if second.as_ref().is_none_or(|(_, s)| sig > *s) {
                    second = Some((ap.ap.clone(), sig));
                }
            }
            let is_blind = best.as_ref().is_none_or(|(_, s)| *s < threshold_dbm);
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
        method: "fdtd_2d".into(),
        solver_iterations,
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WaveGrid {
    pub floor: String,
    pub band: String,
    pub frequency_mhz: f64,
    pub cols: usize,
    pub rows: usize,
    pub step_m: f64,
    /// Effective real refractive-index squared per cell for the time-domain update.
    pub n2: Vec<f32>,
    /// Per-step amplitude damping factor from material/sponge absorption.
    pub damping: Vec<f32>,
    /// Matching free-space grid used as the direct-path reference.
    pub free_n2: Vec<f32>,
    pub free_damping: Vec<f32>,
    /// Grid cell indices of the radiating AP sources.
    pub sources: Vec<usize>,
    pub source_aps: Vec<String>,
    pub source_channels: Vec<Option<u32>>,
    pub omega_rad_per_ns: f64,
    pub dt_ns: f64,
    pub max_steps: usize,
}

/// Build a compact time-domain wave grid for UI animation. The effective
/// wavenumber matches the frequency-domain grid solve so the 0-100 ns animation
/// resolves propagation, reflections, standing waves and absorption damping.
/// # Errors
///
/// Returns an error when the operation fails or input is invalid.
pub fn build_wave_grid(
    floor: &str,
    band: &str,
    step_m: f64,
    floorplans: &[Floorplan],
    profiles: &HashMap<String, WallProfile, impl std::hash::BuildHasher>,
    materials: &HashMap<String, Material, impl std::hash::BuildHasher>,
    aps: &[ApRfInput],
    ap_filter: Option<&str>,
) -> Result<WaveGrid, String> {
    let freq_hz = band_frequency_hz(band).ok_or_else(|| format!("unknown band '{band}'"))?;
    let fp = floorplans.iter().find(|f| f.floor == floor).ok_or_else(|| format!("unknown floor '{floor}'"))?;
    let min_step = (fp.width_m * fp.height_m / 19_000.0).sqrt()
        .max(fp.width_m / 200.0).max(fp.height_m / 200.0);
    let step = step_m.clamp(0.25, 20.0).max(min_step);
    let cols = ((fp.width_m / step).ceil() as usize).clamp(1, 200);
    let rows = ((fp.height_m / step).ceil() as usize).clamp(1, 200);
    if cols * rows > 20_000 { return Err("simulation grid too large".into()); }
    let k0 = 2.0 * PI * freq_hz / C0;
    let k_solve = k0.min(1.0 / step);
    let solve_freq_hz = k_solve * C0 / (2.0 * PI);
    let eps_walls = build_eps_grid(cols, rows, step, solve_freq_hz, freq_hz, fp, profiles, materials, true);
    let eps_free = build_eps_grid(cols, rows, step, solve_freq_hz, freq_hz, fp, profiles, materials, false);
    let c0_m_per_ns = C0 / 1e9;
    let omega_rad_per_ns = k_solve * c0_m_per_ns;
    let mut min_n = f64::INFINITY;
    let collect = |eps: &[Cx], min_n: &mut f64| -> (Vec<f32>, Vec<f32>, Vec<f64>) {
        let mut n2 = Vec::with_capacity(eps.len());
        let mut re_n = Vec::with_capacity(eps.len());
        let mut im_n = Vec::with_capacity(eps.len());
        for e in eps {
            let se = e.sqrt();
            let n = se.re.max(0.25);
            *min_n = min_n.min(n);
            n2.push((n * n) as f32);
            re_n.push(n);
            im_n.push((-se.im / n).max(0.0));
        }
        (n2, Vec::new(), im_n)
    };
    let (n2, _, loss_walls) = collect(&eps_walls, &mut min_n);
    let (free_n2, _, loss_free) = collect(&eps_free, &mut min_n);
    let min_n = min_n.max(0.25);
    // 2D explicit wave stability: c_eff * dt / h <= 1/sqrt(2); use a margin.
    let dt_ns = 0.85 * step * min_n / (c0_m_per_ns * 2.0_f64.sqrt());
    let damp_from = |loss: &[f64]| -> Vec<f32> {
        loss.iter().map(|lr| {
            let gamma = omega_rad_per_ns * *lr;
            ((-gamma * dt_ns).exp()).clamp(0.02, 1.0) as f32
        }).collect()
    };
    let damping = damp_from(&loss_walls);
    let free_damping = damp_from(&loss_free);
    let mut sources = Vec::new();
    let mut source_aps = Vec::new();
    let mut source_channels = Vec::new();
    for ap in aps.iter().filter(|a| a.floor == floor && a.band == band && ap_filter.is_none_or(|f| a.ap == f)) {
        let col = ((ap.x / step).floor() as isize).clamp(1, cols as isize - 2) as usize;
        let row = ((ap.y / step).floor() as isize).clamp(1, rows as isize - 2) as usize;
        sources.push(row * cols + col);
        source_aps.push(ap.ap.clone());
        source_channels.push(ap.channel);
    }
    let max_steps = ((100.0 / dt_ns).ceil() as usize).clamp(1, 2000);
    Ok(WaveGrid {
        floor: floor.to_string(), band: band.to_string(), frequency_mhz: freq_hz / 1e6,
        cols, rows, step_m: step,
        n2, damping, free_n2, free_damping, sources, source_aps, source_channels, omega_rad_per_ns, dt_ns, max_steps,
    })
}

#[derive(Debug, Clone)]
struct RegRule {
    start_mhz: f64,
    end_mhz: f64,
    max_bw_mhz: f64,
    max_eirp_dbm: f64,
    dfs: bool,
}

#[derive(Debug, Clone, Default)]
struct CountryReg {
    region: String,
    rules: Vec<RegRule>,
}

struct RegDb {
    countries: HashMap<String, CountryReg>,
}

fn parse_reg_rule(line: &str) -> Option<RegRule> {
    let inner = line.strip_prefix('(')?;
    let (band, rest) = inner.split_once("), (")?;
    let (power, flags) = rest.split_once(')')?;
    let dfs = flags.split(',').any(|f| f.trim().eq_ignore_ascii_case("DFS"));
    let parts: Vec<&str> = band.split_whitespace().collect();
    if parts.len() != 5 || parts[1] != "-" || parts[3] != "@" {
        return None;
    }
    let start_mhz = parts[0].parse::<f64>().ok()?;
    let end_mhz = parts[2].parse::<f64>().ok()?;
    let max_bw_mhz = parts[4].parse::<f64>().ok()?;
    let p = power.trim();
    let max_eirp_dbm = if let Some(mw) = p.strip_suffix("mW") {
        let mw = mw.trim().parse::<f64>().ok()?;
        if mw <= 0.0 { 0.0 } else { (10.0 * mw.log10()).floor() }
    } else {
        p.parse::<f64>().ok()?.floor()
    };
    Some(RegRule { start_mhz, end_mhz, max_bw_mhz, max_eirp_dbm, dfs })
}

fn parse_regdb(text: &str) -> RegDb {
    let mut countries: HashMap<String, CountryReg> = HashMap::new();
    let mut current: Option<String> = None;
    for line in text.lines() {
        let s = line.trim();
        if s.is_empty() || s.starts_with('#') {
            continue;
        }
        if let Some(rest) = s.strip_prefix("country ") {
            let Some((code, region)) = rest.split_once(':') else {
                current = None;
                continue;
            };
            let code = code.trim().to_ascii_uppercase();
            if code == "00" || code.len() == 2 {
                countries.insert(code.clone(), CountryReg {
                    region: region.trim().to_string(),
                    rules: Vec::new(),
                });
                current = Some(code);
            } else {
                current = None;
            }
            continue;
        }
        let Some(code) = &current else { continue; };
        if !s.starts_with('(') {
            continue;
        }
        if let Some(rule) = parse_reg_rule(s) {
            if let Some(country) = countries.get_mut(code) {
                country.rules.push(rule);
            }
        }
    }
    RegDb { countries }
}

fn regdb() -> &'static RegDb {
    static DB: OnceLock<RegDb> = OnceLock::new();
    DB.get_or_init(|| parse_regdb(include_str!("regdb/db.txt")))
}

fn country_reg(country: Option<&str>) -> &'static CountryReg {
    let db = regdb();
    let code = country.unwrap_or("").trim().to_ascii_uppercase();
    if let Some(reg) = db.countries.get(&code) {
        return reg;
    }
    if let Some(reg) = db.countries.get("00") {
        return reg;
    }
    static EMPTY: OnceLock<CountryReg> = OnceLock::new();
    EMPTY.get_or_init(CountryReg::default)
}

fn reg_rule_for_center(country: Option<&str>, center_mhz: f64, width: u32) -> Option<&'static RegRule> {
    let mut best: Option<&'static RegRule> = None;
    for rule in &country_reg(country).rules {
        if center_mhz >= rule.start_mhz
            && center_mhz <= rule.end_mhz && rule.max_bw_mhz + 0.5 >= f64::from(width) && best.is_none_or(|b| rule.max_eirp_dbm < b.max_eirp_dbm) {
            best = Some(rule);
        }
    }
    best
}

fn reg_limit_for_span(country: Option<&str>, low: f64, high: f64, width: u32) -> Option<(f64, bool)> {
    let rules = &country_reg(country).rules;
    // A single rule only permits the channel when it contains the full
    // occupied span, not merely its center. This matters for 6 GHz 320 MHz
    // blocks near a regulatory band edge (e.g. NL 5945-6425 MHz).
    let mut containing: Option<&RegRule> = None;
    for rule in rules {
        if low >= rule.start_mhz - 0.5
            && high <= rule.end_mhz + 0.5
            && rule.max_bw_mhz + 0.5 >= f64::from(width)
            && containing.is_none_or(|best| rule.max_eirp_dbm < best.max_eirp_dbm)
        {
            containing = Some(rule);
        }
    }
    if let Some(rule) = containing {
        return Some((rule.max_eirp_dbm, rule.dfs));
    }
    // Wide channels may span adjacent regdb rules (e.g. ETSI 160 MHz
    // 36-64 across 5150-5250 and 5250-5350). Cover the occupied span with
    // rules whose max bandwidth is at least half the channel width, taking
    // the strictest EIRP limit and DFS flag.
    if width < 80 { return None; }
    let half = f64::from(width) / 2.0;
    let mut segs: Vec<(f64, f64)> = Vec::new();
    let mut eirp = f64::INFINITY;
    let mut dfs = false;
    for rule in rules {
        let lo = low.max(rule.start_mhz);
        let hi = high.min(rule.end_mhz);
        if hi > lo && rule.max_bw_mhz + 0.5 >= half {
            segs.push((lo, hi));
            eirp = eirp.min(rule.max_eirp_dbm);
            dfs |= rule.dfs;
        }
    }
    if segs.is_empty() { return None; }
    segs.sort_by(|a, b| a.0.partial_cmp(&b.0).unwrap_or(std::cmp::Ordering::Equal));
    let mut covered = low;
    for (lo, hi) in segs {
        if lo > covered + 0.5 { return None; }
        if hi > covered { covered = hi; }
    }
    if covered + 0.5 >= high { Some((eirp, dfs)) } else { None }
}

#[must_use] pub fn max_eirp_dbm(band: &str, ch: u32, width: u32, country: Option<&str>) -> Option<f64> {
    let (low, high) = channel_occupancy_mhz(band, ch, width, country)?;
    reg_limit_for_span(country, low, high, width).map(|(eirp, _)| eirp)
}

fn channel_is_dfs(band: &str, ch: u32, width: u32, country: Option<&str>) -> bool {
    let Some((low, high)) = channel_occupancy_mhz(band, ch, width, country) else {
        return false;
    };
    reg_limit_for_span(country, low, high, width).is_some_and(|(_, dfs)| dfs)
}

fn regulatory_region(country: Option<&str>) -> &'static str {
    let region = &country_reg(country).region;
    if region.contains("FCC") {
        "FCC"
    } else if region.contains("JP") {
        "JP"
    } else {
        "ETSI"
    }
}

fn standard_channels(band: &str) -> Vec<u32> {
    match band {
        "5g" => vec![
            36, 40, 44, 48, 52, 56, 60, 64, 100, 104, 108, 112, 116, 120, 124, 128,
            132, 136, 140, 144, 149, 153, 157, 161, 165,
        ],
        "6g" => (1..=233).step_by(4).collect(),
        _ => Vec::new(),
    }
}

fn all_regulatory_channels(band: &str, country: Option<&str>) -> Vec<u32> {
    let region = regulatory_region(country);
    match band {
        "2g" => match region {
            "FCC" => (1..=11).collect(),
            "JP" => (1..=14).collect(),
            _ => (1..=13).collect(),
        },
        "5g" | "6g" => standard_channels(band)
            .into_iter()
            .filter(|&ch| {
                channel_freq_mhz(band, ch)
                    .and_then(|f| reg_rule_for_center(country, f, 20))
                    .is_some()
            })
            .collect(),
        _ => Vec::new(),
    }
}

#[must_use] pub fn valid_channel_number(band: &str, ch: u32) -> bool {
    match band {
        "2g" => (1..=14).contains(&ch),
        "5g" => [36,40,44,48,52,56,60,64,100,104,108,112,116,120,124,128,132,136,140,144,149,153,157,161,165].contains(&ch),
        "6g" => (1..=233).contains(&ch) && (ch - 1) % 4 == 0,
        _ => false,
    }
}

/// Default planning candidates. All regulatory channels for the region are
/// returned here; `channels_for_ap` applies the default ETSI 10-minute CAC
/// exclusion (channels/blocks overlapping 5600-5650 MHz) unless the AP
/// explicitly allows them.
#[must_use] pub fn channels_for_band(band: &str, country: Option<&str>) -> Vec<u32> {
    let region = regulatory_region(country);
    match band {
        "2g" => match region {
            "FCC" => vec![1, 6, 11],
            "JP" => vec![1, 6, 11, 14],
            _ => vec![1, 5, 9, 13],
        },
        "5g" => all_regulatory_channels("5g", country),
        "6g" => all_regulatory_channels("6g", country),
        _ => Vec::new(),
    }
}

fn htmode_width_mhz(htmode: Option<&str>) -> u32 {
    let h = htmode.unwrap_or("").to_ascii_uppercase();
    let digits: String = h.chars().filter(char::is_ascii_digit).collect();
    let w = digits.parse::<u32>().unwrap_or(20);
    if w >= 320 { 320 } else if w >= 160 { 160 } else if w >= 80 { 80 } else if w >= 40 { 40 } else { 20 }
}

fn channel_width_mhz(ap: &ApRfInput) -> u32 {
    let w = htmode_width_mhz(ap.htmode.as_deref());
    if ap.band == "2g" && w > 40 { 40 } else if ap.band == "5g" && w > 160 { 160 } else { w }
}

/// Validate a manually chosen channel against the regulatory domain and the
/// AP's configured channel width.
/// # Errors
///
/// Returns an error when the operation fails or input is invalid.
pub fn validate_channel_for_width(
    band: &str, htmode: Option<&str>, country: Option<&str>, ch: u32,
) -> Result<(), String> {
    if !valid_channel_number(band, ch) {
        return Err(format!("channel {ch} is not valid for band {band}"));
    }
    let allowed = all_regulatory_channels(band, country);
    if !allowed.contains(&ch) {
        return Err(format!(
            "channel {ch} is not allowed for band {band} in regulatory domain {}",
            country.unwrap_or("default"),
        ));
    }
    let width = if band == "2g" {
        htmode_width_mhz(htmode).min(40)
    } else if band == "5g" {
        htmode_width_mhz(htmode).min(160)
    } else {
        htmode_width_mhz(htmode)
    };
    if channel_occupancy_mhz(band, ch, width, country).is_none()
        || max_eirp_dbm(band, ch, width, country).is_none()
    {
        return Err(format!("channel {ch} cannot be used with {width} MHz on band {band}"));
    }
    Ok(())
}

fn max_2g_channel(country: Option<&str>) -> u32 {
    match regulatory_region(country) {
        "FCC" => 11,
        "JP" => 14,
        _ => 13,
    }
}

fn channel_block_start(band: &str, ch: u32, width: u32) -> Option<u32> {
    if width <= 20 { return Some(ch); }
    match band {
        "5g" => {
            let starts: &[u32] = match width {
                160 => &[36, 100],
                80 => &[36, 52, 100, 116, 132, 149],
                40 => &[36, 44, 52, 60, 100, 108, 116, 124, 132, 140, 149, 157],
                _ => return Some(ch),
            };
            let need = width / 20;
            starts.iter().copied().find(|s| ch >= *s && ch <= *s + 4 * (need - 1))
        }
        "6g" => {
            let step = (width / 20) * 4;
            Some(1 + ((ch.saturating_sub(1)) / step) * step)
        }
        _ => Some(ch),
    }
}

fn max_tx_power_dbm(ap: &ApRfInput, ch: u32) -> Option<f64> {
    let width = channel_width_mhz(ap);
    max_eirp_dbm(&ap.band, ch, width, ap.country.as_deref())
        .map(|eirp| (eirp - ap.antenna_gain_dbi).clamp(0.0, 33.0))
}

fn is_10min_cac_channel(ap: &ApRfInput, ch: u32, width: u32) -> bool {
    if ap.band != "5g" || regulatory_region(ap.country.as_deref()) != "ETSI" {
        return false;
    }
    let Some((low, high)) = channel_occupancy_mhz("5g", ch, width, ap.country.as_deref()) else {
        return false;
    };
    // ETSI weather-radar sub-band: nominal channel bandwidth partly within
    // 5600-5650 MHz requires a 10-minute CAC; other DFS channels are 60 s.
    high > 5600.0 && low < 5650.0
}

fn channels_for_ap(ap: &ApRfInput, override_channels: Option<&HashMap<String, Vec<u32>, std::collections::hash_map::RandomState>>) -> Vec<u32> {
    let width = channel_width_mhz(ap);
    let explicit = override_channels.and_then(|m| m.get(&ap.band)).is_some() || !ap.allowed_channels.is_empty();
    let mut base: Vec<u32> = if let Some(list) = override_channels.and_then(|m| m.get(&ap.band)) {
        list.clone()
    } else if !ap.allowed_channels.is_empty() {
        ap.allowed_channels.clone()
    } else {
        channels_for_band(&ap.band, ap.country.as_deref())
    };
    base.retain(|ch| valid_channel_number(&ap.band, *ch));
    base.sort_unstable(); base.dedup();
    base.retain(|ch| max_eirp_dbm(&ap.band, *ch, width, ap.country.as_deref()).is_some());
    if width <= 20 {
        if !explicit {
            base.retain(|ch| !is_10min_cac_channel(ap, *ch, width));
        }
        return base;
    }
    if ap.band == "5g" || ap.band == "6g" {
        // Collapse channels into their width-sized block (36/40/44/48 are one
        // HE80 block), and recommend the lowest allowed primary in each block.
        let mut blocks: std::collections::BTreeMap<u32, u32> = std::collections::BTreeMap::new();
        for ch in base {
            if let Some(start) = channel_block_start(&ap.band, ch, width) {
                if max_eirp_dbm(&ap.band, start, width, ap.country.as_deref()).is_some() {
                    let entry = blocks.entry(start).or_insert(ch);
                    if ch < *entry { *entry = ch; }
                }
            }
        }
        let mut out: Vec<u32> = blocks.into_values().collect();
        if !explicit {
            out.retain(|ch| !is_10min_cac_channel(ap, *ch, width));
        }
        return out;
    }
    if ap.band == "2g" {
        // Collapse primaries that map to the same 40 MHz occupancy block
        // (e.g. primary 9 and 13 both occupy 2442-2482 MHz in ETSI), keeping
        // the lowest allowed primary per block.
        let mut blocks: std::collections::BTreeMap<(i64, i64), u32> = std::collections::BTreeMap::new();
        for ch in base {
            if let Some((low, high)) = channel_occupancy_mhz("2g", ch, 40, ap.country.as_deref()) {
                if max_eirp_dbm("2g", ch, 40, ap.country.as_deref()).is_none() {
                    continue;
                }
                let key = ((low * 10.0).round() as i64, (high * 10.0).round() as i64);
                blocks.entry(key).and_modify(|e| { if ch < *e { *e = ch; } }).or_insert(ch);
            }
        }
        return blocks.into_values().collect();
    }
    base
}

#[must_use] pub(crate) fn channel_frequency_mhz(band: &str, ch: u32) -> Option<f64> {
    channel_freq_mhz(band, ch)
}

fn channel_freq_mhz(band: &str, ch: u32) -> Option<f64> {
    match band {
        "2g" => Some(2412.0 + (f64::from(ch) - 1.0) * 5.0),
        "5g" => Some(match ch {
            36 => 5180.0, 40 => 5200.0, 44 => 5220.0, 48 => 5240.0,
            52 => 5260.0, 56 => 5280.0, 60 => 5300.0, 64 => 5320.0,
            100 => 5500.0, 104 => 5520.0, 108 => 5540.0, 112 => 5560.0,
            116 => 5580.0, 120 => 5600.0, 124 => 5620.0, 128 => 5640.0,
            132 => 5660.0, 136 => 5680.0, 140 => 5700.0, 144 => 5720.0,
            149 => 5745.0, 153 => 5765.0, 157 => 5785.0, 161 => 5805.0, 165 => 5825.0,
            _ => return None,
        }),
        "6g" => Some(5955.0 + f64::from(ch.saturating_sub(1) / 4) * 20.0),
        _ => None,
    }
}

/// Occupied frequency span `(low_mhz, high_mhz)` for a channel at the given
/// width. On 2.4 GHz a 40 MHz channel uses the primary plus the adjacent
/// 20 MHz channel (HT40+ when it fits in the regulatory band, else HT40-).
fn channel_occupancy_mhz(band: &str, ch: u32, width: u32, country: Option<&str>) -> Option<(f64, f64)> {
    let width = if band == "2g" && width > 20 { 40 } else { width };
    if width <= 20 {
        let f = channel_freq_mhz(band, ch)?;
        return Some((f - 10.0, f + 10.0));
    }
    if band == "2g" {
        let f = channel_freq_mhz(band, ch)?;
        let max = max_2g_channel(country);
        let center = if ch + 4 <= max {
            f + 10.0
        } else if ch >= 5 {
            f - 10.0
        } else {
            return None;
        };
        return Some((center - 20.0, center + 20.0));
    }
    let start = channel_block_start(band, ch, width)?;
    let fs = channel_freq_mhz(band, start)?;
    let center = fs + (f64::from(width) - 20.0) / 2.0;
    Some((center - f64::from(width) / 2.0, center + f64::from(width) / 2.0))
}

fn channel_overlap_mhz(
    band: &str, ch1: u32, w1: u32, c1: Option<&str>,
    ch2: u32, w2: u32, c2: Option<&str>,
) -> f64 {
    let (Some((a0, a1)), Some((b0, b1))) = (
        channel_occupancy_mhz(band, ch1, w1, c1),
        channel_occupancy_mhz(band, ch2, w2, c2),
    ) else { return 0.0; };
    (a1.min(b1) - a0.max(b0)).max(0.0)
}

/// Long-term per-channel interference observation collected from AP survey
/// telemetry (ClickHouse): worst observed noise and non-own airtime.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ChannelObservation {
    #[serde(default)]
    pub host: String,
    #[serde(default)]
    pub band: String,
    #[serde(default)]
    pub channel: u32,
    #[serde(default)]
    pub frequency_mhz: u32,
    #[serde(default)]
    pub noise_dbm: Option<f64>,
    #[serde(default)]
    pub not_ours_util_pct: Option<f64>,
    #[serde(default)]
    pub noise_samples: u64,
    #[serde(default)]
    pub airtime_samples: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RfChange {
    pub ap: String,
    pub band: String,
    pub floor: String,
    #[serde(default)]
    pub htmode: Option<String>,
    #[serde(default)]
    pub channel_width_mhz: u32,
    pub current_channel: Option<u32>,
    pub recommended_channel: u32,
    pub current_txpower_dbm: f64,
    pub recommended_txpower_dbm: f64,
    #[serde(default)]
    pub long_term_noise_dbm: Option<f64>,
    #[serde(default)]
    pub long_term_not_ours_util_pct: Option<f64>,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RfPlanSummary {
    pub blind_cells_before: usize,
    pub blind_cells_after: usize,
    pub covered_pct_before: f64,
    pub covered_pct_after: f64,
    pub overlapping_pairs_before: usize,
    pub overlapping_pairs_after: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RfPlan {
    pub generated_ms: u64,
    pub floors: Vec<String>,
    pub bands: Vec<String>,
    pub changes: Vec<RfChange>,
    pub summary: RfPlanSummary,
    pub requires_approval: bool,
    #[serde(default)]
    pub history_days: u32,
    #[serde(default)]
    pub history_channels: usize,
}

fn overlapping_pairs(aps: &[ApRfInput]) -> usize {
    let mut n = 0;
    for i in 0..aps.len() {
        for j in i + 1..aps.len() {
            let (Some(a), Some(b)) = (aps[i].channel, aps[j].channel) else { continue; };
            if aps[i].band != aps[j].band { continue; }
            if channel_overlap_mhz(
                &aps[i].band, a, channel_width_mhz(&aps[i]), aps[i].country.as_deref(),
                b, channel_width_mhz(&aps[j]), aps[j].country.as_deref(),
            ) > 0.0 {
                n += 1;
            }
        }
    }
    n
}

/// Compute channel/TX-power recommendations using the floorplan model.
/// This is deterministic and does not modify configuration; callers can
/// require explicit approval before applying changes to a candidate config.
fn history_lookup(observations: &[ChannelObservation]) -> HashMap<(String, u32), Vec<ChannelObservation>> {
    let mut out: HashMap<(String, u32), Vec<ChannelObservation>> = HashMap::new();
    for o in observations {
        if o.channel == 0 || o.band.is_empty() { continue; }
        out.entry((o.band.clone(), o.channel)).or_default().push(o.clone());
    }
    out
}

/// Aggregate long-term interference for a candidate channel/width, weighted
/// toward observations from the AP itself and nearby APs (area-aware).
/// Returns `(penalty, worst_noise_dbm, worst_not_ours_pct)`.
fn channel_history_penalty(
    history: &HashMap<(String, u32), Vec<ChannelObservation>, impl std::hash::BuildHasher>,
    ap: &ApRfInput,
    positions: &HashMap<String, (String, f64, f64, f64), impl std::hash::BuildHasher>,
    band: &str, ch: u32, width: u32, country: Option<&str>,
) -> (f64, Option<f64>, Option<f64>) {
    let mut subs: Vec<u32> = Vec::new();
    if band == "2g" {
        let Some((low, high)) = channel_occupancy_mhz("2g", ch, width, country) else {
            return (0.0, None, None);
        };
        for c in 1..=14u32 {
            if let Some(f) = channel_freq_mhz("2g", c) {
                if f >= low - 0.1 && f <= high + 0.1 { subs.push(c); }
            }
        }
    } else if width > 20 && (band == "5g" || band == "6g") {
        if let Some(start) = channel_block_start(band, ch, width) {
            let need = width / 20;
            for i in 0..need { subs.push(start + 4 * i); }
        }
    } else {
        subs.push(ch);
    }
    let ap_pos = positions.get(&ap.ap).cloned().unwrap_or_else(|| (ap.floor.clone(), ap.x, ap.y, 0.0));
    let mut noise: Option<f64> = None;
    let mut util: Option<f64> = None;
    let mut noise_pen = 0.0f64;
    let mut util_pen = 0.0f64;
    for sc in subs {
        let Some(list) = history.get(&(band.to_string(), sc)) else { continue; };
        for o in list {
            let weight = if o.host.is_empty() || o.host == ap.ap {
                1.0
            } else if let Some((floor, x, y, z)) = positions.get(&o.host) {
                let z_ap = positions.get(&ap.ap).map_or(0.0, |p| p.3);
                let dz = z_ap - *z;
                let d = (((ap.x - x).powi(2) + (ap.y - y).powi(2) + dz * dz).sqrt()).max(0.5);
                let _ = floor;
                (-d / 20.0).exp()
            } else {
                0.5
            };
            if weight < 0.05 { continue; }
            if let Some(n) = o.noise_dbm {
                if (-110.0..=-20.0).contains(&n) {
                    noise = Some(noise.map_or(n, |v| v.max(n)));
                    noise_pen = noise_pen.max((n + 95.0).max(0.0) * 1.5 * weight);
                }
            }
            if let Some(u) = o.not_ours_util_pct {
                let u = u.clamp(0.0, 100.0);
                util = Some(util.map_or(u, |v| v.max(u)));
                util_pen = util_pen.max(u * weight);
            }
        }
    }
    let _ = ap_pos;
    (noise_pen + util_pen, noise, util)
}

/// Path attenuation between two APs: free-space loss, antenna facing, walls on
/// the same floor, and intervening floor slabs (respecting floor holes).
fn ap_pair_attenuation_db(
    floorplans: &[Floorplan],
    profiles: &HashMap<String, WallProfile, impl std::hash::BuildHasher>,
    materials: &HashMap<String, Material, impl std::hash::BuildHasher>,
    floor_z: &HashMap<String, f64, impl std::hash::BuildHasher>,
    ap: &ApRfInput,
    other: &ApRfInput,
) -> f64 {
    let freq_hz = band_frequency_hz(&ap.band).unwrap_or(5.0e9);
    let z_ap = floor_z.get(&ap.floor).copied().unwrap_or(0.0) + ap.height_m;
    let z_other = floor_z.get(&other.floor).copied().unwrap_or(0.0) + other.height_m;
    let dx = ap.x - other.x;
    let dy = ap.y - other.y;
    let dz = z_ap - z_other;
    let dist = (dx * dx + dy * dy + dz * dz).sqrt().max(0.5);
    let mut loss = fspl_db(dist, freq_hz);
    // Include the antenna patterns in both directions; an omni ceiling mount
    // contributes zero, directional APs are attenuated toward each other.
    loss += 0.5 * (
        facing_penalty(ap.antenna_profile.as_deref(), ap.azimuth_deg, ap.elevation_deg, dx, dy, dz)
        + facing_penalty(other.antenna_profile.as_deref(), other.azimuth_deg, other.elevation_deg, -dx, -dy, -dz)
    );
    if ap.floor == other.floor {
        if let Some(fp) = floorplans.iter().find(|f| f.floor == ap.floor) {
            loss += path_wall_loss_db(
                fp, profiles, materials,
                Point2 { x: ap.x, y: ap.y }, Point2 { x: other.x, y: other.y }, freq_hz,
            );
        }
    } else if let (Some(from_fp), Some(to_fp)) = (
        floorplans.iter().find(|f| f.floor == ap.floor),
        floorplans.iter().find(|f| f.floor == other.floor),
    ) {
        let mx = (ap.x + other.x) * 0.5;
        let my = (ap.y + other.y) * 0.5;
        loss += inter_floor_loss_db(floorplans, from_fp, to_fp, mx, my);
    }
    loss
}

const INTERFERENCE_REFERENCE_LOSS_DB: f64 = 65.0;
const INTERFERENCE_PAIR_SCALE: f64 = 1_000.0;
const CHANNEL_CHANGE_PREFERENCE: f64 = 0.25;
const DFS_CHANNEL_PENALTY: f64 = 50.0;

fn channel_pair_penalty(
    ap: &ApRfInput, ch: u32, other: &ApRfInput, och: u32, path_loss_db: f64,
) -> f64 {
    let width = channel_width_mhz(ap);
    let ow = channel_width_mhz(other);
    let ov = channel_overlap_mhz(
        &ap.band, ch, width, ap.country.as_deref(),
        och, ow, other.country.as_deref(),
    );
    if ov <= 0.0 {
        return 0.0;
    }
    let min_width = f64::from(width.min(ow));
    let full_overlap = ov + 0.5 >= min_width;
    // One frame interfering with one frame (full overlap) is one contention
    // domain; a partial overlap makes one frame interfere with two frames
    // (both 20 MHz halves of the offset channels), so penalize it 2x over
    // same-channel reuse.
    let overlap_factor = if full_overlap { 1.0 } else { 2.0 };
    // Convert the total path attenuation to relative interference power. Walls
    // and floor slabs (and floor holes) therefore determine reuse distance;
    // there is no hard neighbor-radius cutoff.
    let interference = 10.0f64.powf((INTERFERENCE_REFERENCE_LOSS_DB - path_loss_db) / 10.0);
    overlap_factor * INTERFERENCE_PAIR_SCALE * interference
}

fn channel_regulatory_penalty(ap: &ApRfInput, ch: u32, width: u32) -> f64 {
    if channel_is_dfs(&ap.band, ch, width, ap.country.as_deref()) {
        DFS_CHANNEL_PENALTY
    } else {
        0.0
    }
}

fn assign_channels_for_band(
    band_aps: &[usize],
    sim_aps: &[ApRfInput],
    before_plan: &[ApRfInput],
    pair_loss_db: &[Vec<f64>],
    history: &HashMap<(String, u32), Vec<ChannelObservation>, impl std::hash::BuildHasher>,
    host_positions: &HashMap<String, (String, f64, f64, f64), impl std::hash::BuildHasher>,
    override_channels: Option<&HashMap<String, Vec<u32>, std::collections::hash_map::RandomState>>,
    prefer_current: bool,
    forced_first: Option<u32>,
) -> Vec<Option<u32>> {
    let mut assigned = vec![None; band_aps.len()];
    for pos in 0..band_aps.len() {
        let idx = band_aps[pos];
        let ap = &sim_aps[idx];
        let mut channels = channels_for_ap(ap, override_channels);
        if pos == 0 {
            if let Some(fc) = forced_first {
                channels = vec![fc];
            }
        }
        if channels.is_empty() { continue; }
        let width = channel_width_mhz(ap);
        let mut best_ch = channels[0];
        let mut best_score = f64::INFINITY;
        for &ch in &channels {
            let mut score = 0.0;
            for prev_pos in 0..pos {
                if let Some(och) = assigned[prev_pos] {
                    let pidx = band_aps[prev_pos];
                    score += channel_pair_penalty(
                        ap, ch, &sim_aps[pidx], och, pair_loss_db[pos][prev_pos]);
                }
            }
            let (hist_penalty, _, _) = channel_history_penalty(
                history, ap, host_positions, &ap.band, ch, width, ap.country.as_deref());
            score += hist_penalty;
            score += channel_regulatory_penalty(ap, ch, width);
            if prefer_current && before_plan[idx].channel == Some(ch) {
                score -= CHANNEL_CHANGE_PREFERENCE;
            }
            if score < best_score { best_score = score; best_ch = ch; }
        }
        assigned[pos] = Some(best_ch);
    }
    assigned
}

fn channel_assignment_total_score(
    assigned: &[Option<u32>],
    band_aps: &[usize],
    sim_aps: &[ApRfInput],
    before_plan: &[ApRfInput],
    pair_loss_db: &[Vec<f64>],
    history: &HashMap<(String, u32), Vec<ChannelObservation>, impl std::hash::BuildHasher>,
    host_positions: &HashMap<String, (String, f64, f64, f64), impl std::hash::BuildHasher>,
) -> f64 {
    let mut total = 0.0;
    for i in 0..band_aps.len() {
        let idx = band_aps[i];
        let Some(ch) = assigned[i] else { continue; };
        let ap = &sim_aps[idx];
        let (hist_penalty, _, _) = channel_history_penalty(
            history, ap, host_positions, &ap.band, ch, channel_width_mhz(ap), ap.country.as_deref());
        total += hist_penalty;
        total += channel_regulatory_penalty(ap, ch, channel_width_mhz(ap));
        if before_plan[idx].channel != Some(ch) {
            total += CHANNEL_CHANGE_PREFERENCE;
        }
        for j in i + 1..band_aps.len() {
            if let Some(och) = assigned[j] {
                let jdx = band_aps[j];
                total += channel_pair_penalty(
                    ap, ch, &sim_aps[jdx], och, pair_loss_db[i][j]);
            }
        }
    }
    total
}

/// # Errors
///
/// Returns an error when the operation fails or input is invalid.
pub fn plan_channels_and_power(
    floorplans: &[Floorplan],
    profiles: &HashMap<String, WallProfile, impl std::hash::BuildHasher>,
    materials: &HashMap<String, Material, impl std::hash::BuildHasher>,
    aps: &[ApRfInput],
    step_m: f64,
    threshold_dbm: f64,
) -> Result<RfPlan, String> {
    plan_channels_and_power_with_override(floorplans, profiles, materials, aps, step_m, threshold_dbm, None, &[], 0)
}

/// # Errors
///
/// Returns an error when the operation fails or input is invalid.
pub fn plan_channels_and_power_with_override(
    floorplans: &[Floorplan],
    profiles: &HashMap<String, WallProfile, impl std::hash::BuildHasher>,
    materials: &HashMap<String, Material, impl std::hash::BuildHasher>,
    aps: &[ApRfInput],
    step_m: f64,
    threshold_dbm: f64,
    override_channels: Option<&HashMap<String, Vec<u32>, std::collections::hash_map::RandomState>>,
    observations: &[ChannelObservation],
    history_days: u32,
) -> Result<RfPlan, String> {
    let history = history_lookup(observations);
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
    let floor_z: HashMap<String, f64> = floorplans.iter().map(|f| {
        let z = f.z_m.unwrap_or_else(|| floor_number(f) * 3.6);
        (f.floor.clone(), z)
    }).collect();
    let host_positions: HashMap<String, (String, f64, f64, f64)> = sim_aps.iter().map(|a| {
        (a.ap.clone(), (a.floor.clone(), a.x, a.y, floor_z.get(&a.floor).copied().unwrap_or(0.0)))
    }).collect();
    for band in &bands {
        let band_aps: Vec<usize> = sim_aps.iter().enumerate().filter(|(_, a)| &a.band == band).map(|(i, _)| i).collect();
        if band_aps.is_empty() { continue; }
        // Baseline coverage.
        for fp in floorplans {
            if let Ok(sim) = simulate(&fp.floor, band, step_m, floorplans, profiles, materials, &sim_aps, threshold_dbm) {
                blind_before += sim.blind_cells;
                covered_before += sim.covered_cells;
                total_cells += sim.total_cells;
            }
        }
        // Path attenuation between every AP pair in this band, including wall
        // and floor-slab losses (and floor holes). Channel reuse is scored from
        // this attenuation rather than a hard distance/neighbor cutoff.
        let mut pair_loss_db = vec![vec![0.0; band_aps.len()]; band_aps.len()];
        for i in 0..band_aps.len() {
            for j in i + 1..band_aps.len() {
                let loss = ap_pair_attenuation_db(
                    floorplans, profiles, materials, &floor_z,
                    &sim_aps[band_aps[i]], &sim_aps[band_aps[j]],
                );
                pair_loss_db[i][j] = loss;
                pair_loss_db[j][i] = loss;
            }
        }
        // Greedy channel assignment with regulatory domain and channel-width
        // overlap awareness (36/40/44/48 are one 80 MHz channel, not four).
        // Run once without current-channel preference (to avoid getting stuck
        // on a suboptimal channel) and once with a mild preference to keep the
        // existing channel, then pick the lower total score.
        // Multi-start over the first AP's candidate channels avoids greedy
        // traps when history or current channels make channel 5 look best for
        // the first AP (subsequent APs then all join it). For large candidate
        // sets only the unconstrained starts are used.
        let first_channels = channels_for_ap(&sim_aps[band_aps[0]], override_channels);
        let mut best_assignment: Option<Vec<Option<u32>>> = None;
        let mut best_score = f64::INFINITY;
        let mut consider = |prefer_current: bool, forced_first: Option<u32>| {
            let assigned = assign_channels_for_band(
                &band_aps, &sim_aps, &before_plan, &pair_loss_db, &history, &host_positions,
                override_channels, prefer_current, forced_first);
            let score = channel_assignment_total_score(
                &assigned, &band_aps, &sim_aps, &before_plan, &pair_loss_db, &history, &host_positions);
            if score < best_score {
                best_score = score;
                best_assignment = Some(assigned);
            }
        };
        consider(false, None);
        consider(true, None);
        if first_channels.len() <= 8 {
            for &fc in &first_channels {
                consider(false, Some(fc));
                consider(true, Some(fc));
            }
        }
        if let Some(chosen) = best_assignment {
            for (i, &idx) in band_aps.iter().enumerate() {
                sim_aps[idx].channel = chosen[i];
            }
        }
        // Coordinate-descent TX power search: raise to fill blind spots, lower
        // to reduce overlap while keeping coverage above threshold.
        let power_steps = [5.0, 8.0, 11.0, 14.0, 17.0, 20.0];
        for _round in 0..2 {
            for &idx in &band_aps {
                let old = sim_aps[idx].tx_power_dbm;
                let max_tx = sim_aps[idx].channel
                    .and_then(|ch| max_tx_power_dbm(&sim_aps[idx], ch))
                    .unwrap_or(20.0);
                let mut steps: Vec<f64> = power_steps.iter().copied()
                    .filter(|p| *p <= max_tx + 1e-6)
                    .collect();
                if max_tx > 0.0 && !steps.iter().any(|p| (p - max_tx).abs() < 0.01) {
                    steps.push(max_tx);
                }
                if steps.is_empty() {
                    steps.push(max_tx.max(0.0));
                }
                steps.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
                let mut best_power = old;
                let mut best_score = f64::INFINITY;
                for &p in &steps {
                    sim_aps[idx].tx_power_dbm = p;
                    let mut score = p * 0.05;
                    for fp in floorplans {
                        if let Ok(sim) = simulate(&fp.floor, band, step_m, floorplans, profiles, materials, &sim_aps, threshold_dbm) {
                            score += sim.blind_cells as f64 * 1000.0;
                            // Keep a healthy coverage margin; only penalize
                            // really excessive near-field signal.
                            let weak = sim.points.iter()
                                .filter(|pt| pt.signal_dbm.is_none_or(|s| s < threshold_dbm + 12.0))
                                .count() as f64;
                            let hot = sim.points.iter()
                                .filter(|pt| pt.signal_dbm.is_some_and(|s| s > -25.0))
                                .count() as f64;
                            score += weak * 4.0 + hot * 0.02;
                        }
                    }
                    if score < best_score { best_score = score; best_power = p; }
                }
                sim_aps[idx].tx_power_dbm = best_power;
            }
        }
    }
    // Keep 2.4 GHz from dominating band steering: cap 2.4 GHz TX power
    // relative to the same AP's 5 GHz TX power so clients prefer 5 GHz.
    for idx in 0..sim_aps.len() {
        if sim_aps[idx].band != "2g" { continue; }
        let ap_name = sim_aps[idx].ap.clone();
        if let Some(i5) = sim_aps.iter().position(|a| a.ap == ap_name && a.band == "5g") {
            let max_2g_tx = sim_aps[idx].channel
                .and_then(|ch| max_tx_power_dbm(&sim_aps[idx], ch))
                .unwrap_or(20.0);
            let max_2g = (sim_aps[i5].tx_power_dbm - 5.0).max(5.0).min(max_2g_tx);
            if sim_aps[idx].tx_power_dbm > max_2g {
                sim_aps[idx].tx_power_dbm = max_2g;
            }
        }
    }
    for band in &bands {
        let band_aps: Vec<usize> = sim_aps.iter().enumerate().filter(|(_, a)| &a.band == band).map(|(i, _)| i).collect();
        for &idx in &band_aps {
            let old = &before_plan[idx];
            let new = &sim_aps[idx];
            if old.channel != new.channel || (old.tx_power_dbm - new.tx_power_dbm).abs() > 0.01 {
                let rec_ch = new.channel.unwrap_or_else(|| {
                    channels_for_ap(new, override_channels).first().copied()
                        .or_else(|| channels_for_band(&new.band, new.country.as_deref()).first().copied())
                        .unwrap_or(1)
                });
                let (_, hist_noise, hist_util) = channel_history_penalty(
                    &history, new, &host_positions, &new.band, rec_ch, channel_width_mhz(new), new.country.as_deref());
                let mut reason = "minimize co-channel overlap and blind spots from floorplan model".to_string();
                if hist_noise.is_some() || hist_util.is_some() {
                    reason.push_str("; long-term");
                    if let Some(n) = hist_noise { reason.push_str(&format!(" noise {n:.0} dBm")); }
                    if let Some(u) = hist_util { reason.push_str(&format!(", not-ours {u:.0}%")); }
                }
                changes.push(RfChange {
                    ap: new.ap.clone(),
                    band: new.band.clone(),
                    floor: new.floor.clone(),
                    htmode: new.htmode.clone(),
                    channel_width_mhz: channel_width_mhz(new),
                    current_channel: old.channel,
                    recommended_channel: rec_ch,
                    current_txpower_dbm: old.tx_power_dbm,
                    recommended_txpower_dbm: new.tx_power_dbm,
                    long_term_noise_dbm: hist_noise,
                    long_term_not_ours_util_pct: hist_util,
                    reason,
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
            overlapping_pairs_before: overlapping_pairs(&before_plan),
            overlapping_pairs_after: overlapping_pairs(&sim_aps),
        },
        requires_approval: true,
        history_days,
        history_channels: history.len(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metalstud_models_sparse_studs_between_rockwool_and_gypsum() {
        let mats: HashMap<String, Material> = default_materials().into_iter().map(|m| (m.id.clone(), m)).collect();
        let profs: HashMap<String, WallProfile> = default_profiles().into_iter().map(|p| (p.name.clone(), p)).collect();
        let metal_profile = &profs["metalstud_rockwool_gypsum"];
        validate_profile(metal_profile, &mats).unwrap();
        // The profile is two parallel paths (90% insulated cavity, 10% stud),
        // not a continuous metal layer.
        assert!(metal_profile.layers.is_empty());
        assert_eq!(metal_profile.parallel_paths.len(), 2);
        assert!((metal_profile.parallel_paths.iter().map(|p| p.fraction).sum::<f64>() - 1.0).abs() < 1e-9);
        let cavity = WallProfile {
            name: "cavity".into(), description: String::new(),
            layers: vec![
                WallLayer { material: "gypsum".into(), thickness_m: 0.0125 },
                WallLayer { material: "rockwool".into(), thickness_m: 0.09 },
                WallLayer { material: "gypsum".into(), thickness_m: 0.0125 },
            ],
            parallel_paths: vec![],
        };
        let sheet = WallProfile {
            name: "sheet".into(), description: String::new(),
            layers: vec![
                WallLayer { material: "gypsum".into(), thickness_m: 0.0125 },
                WallLayer { material: "metal_stud".into(), thickness_m: 0.0006 },
                WallLayer { material: "gypsum".into(), thickness_m: 0.0125 },
            ],
            parallel_paths: vec![],
        };
        assert!(mats["metal_stud"].conductivity_s_per_m > 1e6, "stud material must be steel");
        for f in [2.437e9, 5.5e9, 6.115e9] {
            let c = wall_response(&cavity, &mats, f);
            let m = wall_response(metal_profile, &mats, f);
            let s = wall_response(&sheet, &mats, f);
            // ~10% of wall area is opaque stud; the rest is the insulated cavity.
            assert!(m.attenuation_db > c.attenuation_db,
                "studs must add some shadowing: cavity {} metal {}", c.attenuation_db, m.attenuation_db);
            assert!(m.attenuation_db < c.attenuation_db + 1.0,
                "sparse studs must not add a continuous-sheet loss: cavity {} metal {}", c.attenuation_db, m.attenuation_db);
            assert!(s.attenuation_db > 30.0, "sheet path should be opaque: {}", s.attenuation_db);
            assert!((m.transmittance + m.reflectance + m.absorption - 1.0).abs() < 1e-6);
        }
        // Validation rejects malformed parallel paths.
        let mut bad = metal_profile.clone();
        bad.parallel_paths[0].fraction = 0.5;
        assert!(validate_profile(&bad, &mats).unwrap_err().contains("sum to 1"));
        let mut both = metal_profile.clone();
        both.layers = cavity.layers.clone();
        assert!(validate_profile(&both, &mats).unwrap_err().contains("either layers or parallel_paths"));
    }

    #[test]
    fn itu_materials_and_low_e_are_frequency_dependent() {
        let mats: HashMap<String, Material> = default_materials().into_iter().map(|m| (m.id.clone(), m)).collect();
        let profs: HashMap<String, WallProfile> = default_profiles().into_iter().map(|p| (p.name.clone(), p)).collect();
        let g24 = wall_response(&profs["glass"], &mats, 2.437e9);
        let g6 = wall_response(&profs["glass"], &mats, 6.115e9);
        let n24 = complex_material_n(&mats["glass"], 2.437e9);
        let n6 = complex_material_n(&mats["glass"], 6.115e9);
        assert!(n6.im.abs() > n24.im.abs(), "ITU glass loss must increase with frequency");
        assert!((g6.attenuation_db - g24.attenuation_db).abs() > 0.5,
            "glass wall response must be frequency dependent: {:.2} vs {:.2}", g24.attenuation_db, g6.attenuation_db);
        let c24 = wall_response(&profs["concrete"], &mats, 2.437e9);
        let c6 = wall_response(&profs["concrete"], &mats, 6.115e9);
        assert!((c6.attenuation_db - c24.attenuation_db).abs() > 0.2, "concrete must vary with frequency");
        // low-e is an effective ~10 ohm/sq conductive sheet: high reflectance in all bands.
        for f in [2.437e9, 5.5e9, 6.115e9] {
            let r = wall_response(&profs["low_e_glazing"], &mats, f);
            assert!(r.reflectance > 0.5 && r.attenuation_db > 5.0, "low-e response implausible at {f}: {r:?}");
        }
    }

    #[test]
    fn non_dfs_channels_are_preferred() {
        let profs: HashMap<String, WallProfile> = default_profiles().into_iter().map(|p| (p.name.clone(), p)).collect();
        let mats: HashMap<String, Material> = default_materials().into_iter().map(|m| (m.id.clone(), m)).collect();
        let fp = Floorplan { floor: "1".into(), site: String::new(), holes: vec![], name: "Ground".into(),
            width_m: 40.0, height_m: 20.0, image_svg: None, scale_m_per_unit: 1.0,
            scale_source: "explicit".into(), scale_confidence: 1.0, walls: vec![],
            ap_placements: vec![], areas: Vec::new(), default_wall_profile: None, default_wall_attenuation_db: 3.0,
            floor_attenuation_db: 12.0, z_m: Some(0.0) };
        let mk = |name: &str, x: f64, ch: Option<u32>| ApRfInput {
            ap: name.into(), floor: "1".into(), x, y: 10.0, height_m: 3.0,
            azimuth_deg: None, elevation_deg: Some(-90.0), tx_power_dbm: 20.0,
            antenna_gain_dbi: 3.0, antenna_profile: None, band: "5g".into(), channel: ch,
            htmode: Some("HE80".into()), country: Some("NL".into()),
            allowed_channels: vec![],
        };
        let three = vec![mk("a1", 10.0, None), mk("a2", 14.0, None), mk("a3", 18.0, None)];
        let plan = plan_channels_and_power(&[fp.clone()], &profs, &mats, &three, 4.0, -67.0).unwrap();
        let channels: Vec<u32> = ["a1", "a2", "a3"].iter().map(|a| {
            plan.changes.iter().find(|c| c.ap == *a && c.band == "5g").map(|c| c.recommended_channel).unwrap()
        }).collect();
        assert!(channels.contains(&36), "non-DFS 36 must be used: {channels:?}");
        assert!(channels.contains(&149), "non-DFS 149 must be used: {channels:?}");
        assert!(channels.iter().filter(|ch| channel_is_dfs("5g", **ch, 80, Some("NL"))).count() <= 1,
            "at most one DFS channel with 3 APs: {channels:?}");
        assert!(channel_is_dfs("5g", 52, 80, Some("NL")));
        assert!(!channel_is_dfs("5g", 36, 80, Some("NL")));
        assert!(!channel_is_dfs("5g", 149, 80, Some("NL")));

        // Existing all-DFS assignment should be moved to use non-DFS blocks.
        let dfs_current = vec![mk("a1", 10.0, Some(52)), mk("a2", 14.0, Some(100)), mk("a3", 18.0, Some(132))];
        let plan2 = plan_channels_and_power(&[fp], &profs, &mats, &dfs_current, 4.0, -67.0).unwrap();
        let channels2: Vec<u32> = ["a1", "a2", "a3"].iter().map(|a| {
            plan2.changes.iter().find(|c| c.ap == *a && c.band == "5g").map_or_else(|| dfs_current.iter().find(|ap| ap.ap == *a).unwrap().channel.unwrap(), |c| c.recommended_channel)
        }).collect();
        assert!(channels2.contains(&36), "{channels2:?}");
        assert!(channels2.contains(&149), "{channels2:?}");
    }

    #[test]
    fn channel_reuse_is_attenuation_based() {
        let profs: HashMap<String, WallProfile> = default_profiles().into_iter().map(|p| (p.name.clone(), p)).collect();
        let mats: HashMap<String, Material> = default_materials().into_iter().map(|m| (m.id.clone(), m)).collect();
        let floorplan = |walls: Vec<Wall>| Floorplan {
            floor: "1".into(), site: String::new(), holes: vec![], name: "Ground".into(),
            width_m: 40.0, height_m: 20.0, image_svg: None, scale_m_per_unit: 1.0,
            scale_source: "explicit".into(), scale_confidence: 1.0, walls,
            ap_placements: vec![], areas: Vec::new(), default_wall_profile: None,
            default_wall_attenuation_db: 3.0, floor_attenuation_db: 12.0, z_m: Some(0.0),
        };
        let ap = |name: &str, x: f64| ApRfInput {
            ap: name.into(), floor: "1".into(), x, y: 10.0, height_m: 3.0,
            azimuth_deg: None, elevation_deg: Some(-90.0), tx_power_dbm: 20.0,
            antenna_gain_dbi: 3.0, antenna_profile: None, band: "2g".into(), channel: None,
            htmode: Some("HE20".into()), country: Some("NL".into()),
            allowed_channels: vec![1, 5],
        };
        let aps = vec![ap("a1", 10.0), ap("a2", 16.0)];
        let obs = vec![ChannelObservation {
            host: String::new(), band: "2g".into(), channel: 5, frequency_mhz: 2432,
            noise_dbm: Some(-60.0), not_ours_util_pct: Some(50.0),
            noise_samples: 100, airtime_samples: 100,
        }];
        let open = floorplan(vec![]);
        let walled = floorplan(vec![Wall {
            id: "w1".into(),
            start: Point2 { x: 13.0, y: 0.0 }, end: Point2 { x: 13.0, y: 20.0 },
            profile: None, attenuation_db: Some(40.0),
        }]);
        let floor_z: HashMap<String, f64> = [("1".to_string(), 0.0)].into_iter().collect();
        let open_loss = ap_pair_attenuation_db(&[open.clone()], &profs, &mats, &floor_z, &aps[0], &aps[1]);
        let wall_loss = ap_pair_attenuation_db(&[walled.clone()], &profs, &mats, &floor_z, &aps[0], &aps[1]);
        assert!(wall_loss >= open_loss + 39.9,
            "wall attenuation must be part of AP pair loss: open {open_loss:.1} walled {wall_loss:.1}");

        let plan_open = plan_channels_and_power_with_override(
            &[open], &profs, &mats, &aps, 4.0, -67.0, None, &obs, 7).unwrap();
        let plan_wall = plan_channels_and_power_with_override(
            &[walled], &profs, &mats, &aps, 4.0, -67.0, None, &obs, 7).unwrap();
        let ch = |plan: &RfPlan, ap_name: &str| plan.changes.iter()
            .find(|c| c.ap == ap_name && c.band == "2g")
            .map(|c| c.recommended_channel)
            .unwrap();
        let open_ch = [ch(&plan_open, "a1"), ch(&plan_open, "a2")];
        let wall_ch = [ch(&plan_wall, "a1"), ch(&plan_wall, "a2")];
        assert_ne!(open_ch[0], open_ch[1],
            "without attenuation the second AP should avoid the noisy alternate: {open_ch:?}");
        assert_eq!(wall_ch[0], wall_ch[1],
            "a high-loss wall should make co-channel reuse cheaper than the noisy alternate: {wall_ch:?}");

        // Floor slabs attenuate cross-floor interference; a floor hole removes
        // that attenuation.
        let lower = Floorplan { floor: "0".into(), z_m: Some(0.0), ..floorplan(vec![]) };
        let mut upper = Floorplan { floor: "1".into(), z_m: Some(3.6), floor_attenuation_db: 30.0, ..floorplan(vec![]) };
        let mut lower_ap = aps[0].clone();
        lower_ap.floor = "0".into();
        let mut upper_ap = aps[1].clone();
        upper_ap.floor = "1".into();
        upper_ap.x = lower_ap.x;
        upper_ap.y = lower_ap.y;
        let floor_z: HashMap<String, f64> = [("0".to_string(), 0.0), ("1".to_string(), 3.6)].into_iter().collect();
        let solid_loss = ap_pair_attenuation_db(
            &[lower.clone(), upper.clone()], &profs, &mats, &floor_z, &lower_ap, &upper_ap);
        upper.holes.push(FloorHole { points: vec![
            Point2 { x: 0.0, y: 0.0 }, Point2 { x: 40.0, y: 0.0 },
            Point2 { x: 40.0, y: 20.0 }, Point2 { x: 0.0, y: 20.0 },
        ] });
        let hole_loss = ap_pair_attenuation_db(
            &[lower, upper], &profs, &mats, &floor_z, &lower_ap, &upper_ap);
        assert!(solid_loss >= hole_loss + 29.9,
            "floor slab must attenuate cross-floor AP pair: solid {solid_loss:.1} hole {hole_loss:.1}");
    }

    #[test]
    fn etsi_160mhz_cac_and_antenna_gain_power_cap() {
        let ap160 = ApRfInput {
            ap: "a".into(), floor: "1".into(), x: 2.0, y: 2.0, height_m: 3.0,
            azimuth_deg: None, elevation_deg: Some(-90.0), tx_power_dbm: 20.0,
            antenna_gain_dbi: 3.0, antenna_profile: None, band: "5g".into(), channel: None,
            htmode: Some("HE160".into()), country: Some("NL".into()), allowed_channels: vec![],
        };
        // 100-128 (160 MHz) overlaps 5600-5650, so it needs 10-minute CAC
        // and is excluded from the default candidate set; 36-64 remains.
        assert_eq!(channels_for_ap(&ap160, None), vec![36]);
        let explicit = ApRfInput { allowed_channels: vec![100, 116], ..ap160.clone() };
        assert_eq!(channels_for_ap(&explicit, None), vec![100]);
        let high_gain = ApRfInput { htmode: Some("HE80".into()), allowed_channels: vec![149], antenna_gain_dbi: 10.0, ..ap160.clone() };
        assert_eq!(max_tx_power_dbm(&high_gain, 149), Some(3.0));
        let too_much_gain = ApRfInput { htmode: Some("HE80".into()), allowed_channels: vec![149], antenna_gain_dbi: 20.0, ..ap160 };
        assert_eq!(max_tx_power_dbm(&too_much_gain, 149), Some(0.0));
    }

    #[test]
    fn band_6ghz_channel_list_and_widths_respect_regdb_spans() {
        // NL lower 6 GHz LPI: 5945-6425 MHz @ 320 MHz, 23 dBm.
        let nl = channels_for_band("6g", Some("NL"));
        assert_eq!(nl.len(), 24, "{nl:?}");
        assert_eq!(nl.first(), Some(&1));
        assert_eq!(nl.last(), Some(&93));
        // 320 MHz block 1 spans 5945-6265; block 65 spans 6265-6585 and does
        // not fit the NL 5945-6425 rule.
        assert!(validate_channel_for_width("6g", Some("EHT320"), Some("NL"), 1).is_ok());
        assert!(validate_channel_for_width("6g", Some("EHT320"), Some("NL"), 65).is_err());
        assert_eq!(max_eirp_dbm("6g", 65, 320, Some("NL")), None);
        assert!(validate_channel_for_width("6g", Some("EHT160"), Some("NL"), 49).is_ok());
        assert!(validate_channel_for_width("6g", Some("EHT160"), Some("NL"), 65).is_ok());
        assert!(validate_channel_for_width("6g", Some("EHT160"), Some("NL"), 97).is_err());
        let mk = |band: &str, htmode: &str, country: &str| ApRfInput {
            ap: "a".into(), floor: "1".into(), x: 2.0, y: 2.0, height_m: 3.0,
            azimuth_deg: None, elevation_deg: Some(-90.0), tx_power_dbm: 20.0,
            antenna_gain_dbi: 3.0, antenna_profile: None, band: band.into(), channel: None,
            htmode: Some(htmode.into()), country: Some(country.into()), allowed_channels: vec![],
        };
        assert_eq!(channels_for_ap(&mk("6g", "EHT320", "NL"), None), vec![1]);
        assert_eq!(channels_for_ap(&mk("6g", "EHT160", "NL"), None), vec![1, 33, 65]);
        // High-density 20 MHz 6 GHz: all 24 NL 20 MHz channels are candidates
        // (no block collapse), and both HE20 and EHT20 validate.
        let ch20 = channels_for_ap(&mk("6g", "HE20", "NL"), None);
        assert_eq!(ch20.len(), 24, "{ch20:?}");
        assert!(ch20.contains(&1) && ch20.contains(&5) && ch20.contains(&93));
        assert!(validate_channel_for_width("6g", Some("HE20"), Some("NL"), 1).is_ok());
        assert!(validate_channel_for_width("6g", Some("EHT20"), Some("NL"), 93).is_ok());
        assert!(validate_channel_for_width("6g", Some("HE20"), Some("NL"), 97).is_err());
        // US full 6 GHz: 5925-7125 MHz, 320 MHz blocks 1, 65 and 129 fit.
        let us = channels_for_band("6g", Some("US"));
        assert_eq!(us.len(), 59, "{us:?}");
        assert_eq!(us.last(), Some(&233));
        assert_eq!(channels_for_ap(&mk("6g", "EHT320", "US"), None), vec![1, 65, 129]);
        assert!(validate_channel_for_width("6g", Some("EHT320"), Some("US"), 193).is_err());
        // A dense 20 MHz 6 GHz plan keeps separate non-overlapping primaries.
        let mut a1 = mk("6g", "HE20", "NL"); a1.ap = "a1".into(); a1.channel = Some(1);
        let mut a2 = mk("6g", "HE20", "NL"); a2.ap = "a2".into(); a2.channel = Some(5);
        let mut a3 = mk("6g", "HE20", "NL"); a3.ap = "a3".into(); a3.channel = Some(9);
        let fp = Floorplan {
            floor: "1".into(), site: String::new(), holes: vec![], name: "Ground".into(),
            width_m: 20.0, height_m: 10.0, image_svg: None, scale_m_per_unit: 1.0,
            scale_source: "explicit".into(), scale_confidence: 1.0, walls: vec![],
            ap_placements: vec![], areas: Vec::new(), default_wall_profile: None,
            default_wall_attenuation_db: 3.0, floor_attenuation_db: 12.0, z_m: Some(0.0),
        };
        let profs: HashMap<String, WallProfile> = default_profiles().into_iter().map(|p| (p.name.clone(), p)).collect();
        let mats: HashMap<String, Material> = default_materials().into_iter().map(|m| (m.id.clone(), m)).collect();
        let plan = plan_channels_and_power(&[fp], &profs, &mats, &[a1, a2, a3], 4.0, -67.0).unwrap();
        let assigned: Vec<u32> = ["a1", "a2", "a3"].iter()
            .map(|name| plan.changes.iter().find(|c| c.ap == *name && c.band == "6g")
                .map_or(0, |c| c.recommended_channel))
            .collect();
        assert!(assigned.iter().all(|&ch| ch > 0), "{assigned:?}");
        let unique: std::collections::HashSet<u32> = assigned.iter().copied().collect();
        assert_eq!(unique.len(), 3, "20 MHz 6 GHz APs must not overlap: {assigned:?}");
    }

    #[test]
    fn regulatory_eirp_limits_are_enforced() {
        assert_eq!(max_eirp_dbm("2g", 1, 40, Some("NL")), Some(20.0));
        assert_eq!(max_eirp_dbm("5g", 36, 80, Some("NL")), Some(23.0));
        assert_eq!(max_eirp_dbm("5g", 52, 80, Some("NL")), Some(20.0));
        assert_eq!(max_eirp_dbm("5g", 100, 80, Some("NL")), Some(26.0));
        // 80 MHz block 132-144 spans 5650-5730 MHz, crossing into the
        // 5725-5875 MHz 13 dBm EIRP SRD rule, so the strictest rule wins.
        assert_eq!(max_eirp_dbm("5g", 132, 80, Some("NL")), Some(13.0));
        assert_eq!(max_eirp_dbm("5g", 149, 80, Some("NL")), Some(13.0));
        assert_eq!(max_eirp_dbm("5g", 149, 80, Some("US")), Some(30.0));
        assert_eq!(max_eirp_dbm("6g", 1, 320, Some("NL")), Some(23.0));

        let profs: HashMap<String, WallProfile> = default_profiles().into_iter().map(|p| (p.name.clone(), p)).collect();
        let mats: HashMap<String, Material> = default_materials().into_iter().map(|m| (m.id.clone(), m)).collect();
        let fp = Floorplan { floor: "1".into(), site: String::new(), holes: vec![], name: "Ground".into(),
            width_m: 20.0, height_m: 10.0, image_svg: None, scale_m_per_unit: 1.0,
            scale_source: "explicit".into(), scale_confidence: 1.0, walls: vec![],
            ap_placements: vec![], areas: Vec::new(), default_wall_profile: None, default_wall_attenuation_db: 3.0,
            floor_attenuation_db: 12.0, z_m: Some(0.0) };
        let mk = |ap: &str, band: &str, htmode: &str, ch: u32| ApRfInput {
            ap: ap.into(), floor: "1".into(), x: 10.0, y: 5.0, height_m: 3.0,
            azimuth_deg: None, elevation_deg: Some(-90.0), tx_power_dbm: 20.0,
            antenna_gain_dbi: 3.0, antenna_profile: None, band: band.into(), channel: None,
            htmode: Some(htmode.into()), country: Some("NL".into()),
            allowed_channels: vec![ch],
        };
        // 5725-5875 MHz is 13 dBm EIRP in NL -> max 10 dBm TX with 3 dBi gain.
        let plan5 = plan_channels_and_power(&[fp.clone()], &profs, &mats, &[mk("a", "5g", "HE80", 149)], 4.0, -67.0).unwrap();
        let c5 = plan5.changes.iter().find(|c| c.band == "5g").unwrap();
        assert!(c5.recommended_txpower_dbm <= 10.0 + 1e-6, "{c5:?}");
        // 2.4 GHz is 20 dBm EIRP in NL -> max 17 dBm TX.
        let plan2 = plan_channels_and_power(&[fp], &profs, &mats, &[mk("a", "2g", "HE20", 1)], 4.0, -67.0).unwrap();
        let c2 = plan2.changes.iter().find(|c| c.band == "2g").unwrap();
        assert!(c2.recommended_txpower_dbm <= 17.0 + 1e-6, "{c2:?}");
    }

    #[test]
    fn channel_plan_respects_country_and_channel_width() {
        assert_eq!(channels_for_band("2g", Some("NL")), vec![1, 5, 9, 13]);
        assert_eq!(channels_for_band("2g", Some("US")), vec![1, 6, 11]);
        assert!(channels_for_band("5g", Some("NL")).contains(&36));
        assert!(channels_for_band("5g", Some("NL")).contains(&100));
        assert!(channels_for_band("5g", Some("NL")).contains(&149));
        assert!(channels_for_band("5g", Some("NL")).contains(&165));
        assert!(channels_for_band("5g", Some("US")).contains(&149));
        let ap80 = ApRfInput { ap: "a".into(), floor: "1".into(), x: 2.0, y: 2.0, height_m: 3.0,
            azimuth_deg: None, elevation_deg: Some(-90.0), tx_power_dbm: 20.0, antenna_gain_dbi: 3.0, antenna_profile: None,
            band: "5g".into(), channel: None, htmode: Some("HE80".into()), country: Some("NL".into()), allowed_channels: vec![] };
        // ETSI NL: 80 MHz blocks are 36-48, 52-64, 100-112, 132-144 and
        // 149-161. The 116-128 block overlaps 5600-5650 (10-minute CAC) and
        // is excluded by default; 52/100/132 need only the 60 s CAC.
        let cand = channels_for_ap(&ap80, None);
        assert_eq!(cand, vec![36, 52, 100, 132, 149]);
        let ap20 = ApRfInput { htmode: Some("HE20".into()), ..ap80.clone() };
        let cand20 = channels_for_ap(&ap20, None);
        assert!(cand20.contains(&116) && cand20.contains(&132) && cand20.contains(&149));
        assert!(!cand20.contains(&120) && !cand20.contains(&124) && !cand20.contains(&128));
        let ap80_10min = ApRfInput { allowed_channels: vec![116, 120, 124, 128], ..ap80.clone() };
        assert_eq!(channels_for_ap(&ap80_10min, None), vec![116]);
        assert!(validate_channel_for_width("5g", Some("HE80"), Some("NL"), 36).is_ok());
        assert!(validate_channel_for_width("5g", Some("HE80"), Some("NL"), 40).is_ok());
        assert!(validate_channel_for_width("5g", Some("HE80"), Some("NL"), 100).is_ok());
        assert!(validate_channel_for_width("5g", Some("HE80"), Some("NL"), 165).is_err());
        assert!(validate_channel_for_width("5g", Some("HE80"), Some("NL"), 999).is_err());
        assert!(validate_channel_for_width("2g", Some("HE40"), Some("NL"), 1).is_ok());
        assert!(validate_channel_for_width("2g", Some("HE20"), Some("NL"), 1).is_ok());
        let ap_cfg = ApRfInput { allowed_channels: vec![36, 100, 116], ..ap80.clone() };
        assert_eq!(channels_for_ap(&ap_cfg, None), vec![36, 100, 116]);
        let mut ov = HashMap::new(); ov.insert("5g".to_string(), vec![52]);
        assert_eq!(channels_for_ap(&ap80, Some(&ov)), vec![52]);
        crate::assert_f64_eq!(channel_overlap_mhz("5g", 36, 80, Some("NL"), 40, 80, Some("NL")), 80.0);
        crate::assert_f64_eq!(channel_overlap_mhz("5g", 36, 80, Some("NL"), 52, 80, Some("NL")), 0.0);
        // Greedy plan must not place two HE80 APs on the same 80 MHz block.
        let profs: HashMap<String, WallProfile> = default_profiles().into_iter().map(|p| (p.name.clone(), p)).collect();
        let mats: HashMap<String, Material> = default_materials().into_iter().map(|m| (m.id.clone(), m)).collect();
        let fp = Floorplan { floor: "1".into(), site: String::new(), holes: vec![], name: "Ground".into(), width_m: 20.0, height_m: 10.0,
            image_svg: None, scale_m_per_unit: 1.0, scale_source: "explicit".into(), scale_confidence: 1.0,
            walls: vec![], ap_placements: vec![], areas: Vec::new(), default_wall_profile: None, default_wall_attenuation_db: 3.0,
            floor_attenuation_db: 12.0, z_m: Some(0.0) };
        let aps = vec![
            ApRfInput { ap: "a1".into(), floor: "1".into(), x: 3.0, y: 5.0, height_m: 3.0, azimuth_deg: None, elevation_deg: Some(-90.0), tx_power_dbm: 14.0, antenna_gain_dbi: 3.0, antenna_profile: None, band: "5g".into(), channel: Some(36), htmode: Some("HE80".into()), country: Some("NL".into()), allowed_channels: vec![] },
            ApRfInput { ap: "a2".into(), floor: "1".into(), x: 15.0, y: 5.0, height_m: 3.0, azimuth_deg: None, elevation_deg: Some(-90.0), tx_power_dbm: 14.0, antenna_gain_dbi: 3.0, antenna_profile: None, band: "5g".into(), channel: Some(40), htmode: Some("HE80".into()), country: Some("NL".into()), allowed_channels: vec![] },
        ];
        let plan = plan_channels_and_power(&[fp], &profs, &mats, &aps, 2.0, -67.0).unwrap();
        let ch1_change = plan.changes.iter().find(|c| c.ap == "a1").unwrap();
        assert_eq!(ch1_change.htmode.as_deref(), Some("HE80"));
        assert_eq!(ch1_change.channel_width_mhz, 80);
        let ch1 = ch1_change.recommended_channel;
        let ch2 = plan.changes.iter().find(|c| c.ap == "a2").map_or(40, |c| c.recommended_channel);
        crate::assert_f64_eq!(channel_overlap_mhz("5g", ch1, 80, Some("NL"), ch2, 80, Some("NL")), 0.0, "HE80 APs must not share an 80MHz block: {ch1}, {ch2}");
    }

    #[test]
    fn channel_plan_override_and_2g40_occupancy() {
        // 2.4 GHz HE40 occupies primary + adjacent 20 MHz channel.
        crate::assert_f64_eq!(channel_overlap_mhz("2g", 1, 40, Some("NL"), 5, 20, Some("NL")), 20.0);
        crate::assert_f64_eq!(channel_overlap_mhz("2g", 1, 40, Some("NL"), 9, 20, Some("NL")), 0.0);
        crate::assert_f64_eq!(channel_overlap_mhz("2g", 9, 40, Some("NL"), 13, 40, Some("NL")), 40.0);
        let ap2g40 = ApRfInput { ap: "a".into(), floor: "1".into(), x: 2.0, y: 2.0, height_m: 3.0,
            azimuth_deg: None, elevation_deg: Some(-90.0), tx_power_dbm: 20.0, antenna_gain_dbi: 3.0, antenna_profile: None,
            band: "2g".into(), channel: None, htmode: Some("HE40".into()), country: Some("NL".into()),
            allowed_channels: vec![] };
        // 2.4 GHz HE40 collapses duplicate occupancy blocks (9 and 13 share
        // the 2442-2482 MHz block in ETSI).
        assert_eq!(channels_for_ap(&ap2g40, None), vec![1, 5, 9]);
        let mut ov2 = HashMap::new();
        ov2.insert("2g".to_string(), vec![1]);
        assert_eq!(channels_for_ap(&ap2g40, Some(&ov2)), vec![1]);
        // Explicit 5 GHz override overrides AP-group/config base and the
        // 10-minute-CAC default exclusion.
        let ap5 = ApRfInput { ap: "a".into(), floor: "1".into(), x: 2.0, y: 2.0, height_m: 3.0,
            azimuth_deg: None, elevation_deg: Some(-90.0), tx_power_dbm: 20.0, antenna_gain_dbi: 3.0, antenna_profile: None,
            band: "5g".into(), channel: None, htmode: Some("HE80".into()), country: Some("NL".into()),
            allowed_channels: vec![36, 40, 44, 48, 100, 104, 108, 112] };
        let mut ov5 = HashMap::new();
        ov5.insert("5g".to_string(), vec![100, 104, 108, 112]);
        // All four 20 MHz channels collapse to one HE80 candidate.
        assert_eq!(channels_for_ap(&ap5, Some(&ov5)), vec![100]);
    }

    #[test]
    fn channel_plan_avoids_long_term_noise_and_not_ours_airtime() {
        let profs: HashMap<String, WallProfile> = default_profiles().into_iter().map(|p| (p.name.clone(), p)).collect();
        let mats: HashMap<String, Material> = default_materials().into_iter().map(|m| (m.id.clone(), m)).collect();
        let fp = Floorplan { floor: "1".into(), site: String::new(), holes: vec![], name: "Ground".into(), width_m: 20.0, height_m: 10.0,
            image_svg: None, scale_m_per_unit: 1.0, scale_source: "explicit".into(), scale_confidence: 1.0,
            walls: vec![], ap_placements: vec![], areas: Vec::new(), default_wall_profile: None, default_wall_attenuation_db: 3.0,
            floor_attenuation_db: 12.0, z_m: Some(0.0) };
        let ap2 = ApRfInput { ap: "a".into(), floor: "1".into(), x: 5.0, y: 5.0, height_m: 3.0,
            azimuth_deg: None, elevation_deg: Some(-90.0), tx_power_dbm: 14.0, antenna_gain_dbi: 3.0, antenna_profile: None,
            band: "2g".into(), channel: None, htmode: Some("HE20".into()), country: Some("NL".into()),
            allowed_channels: vec![1, 5] };
        let mut ov = HashMap::new();
        ov.insert("2g".to_string(), vec![1, 5]);
        let clean = plan_channels_and_power_with_override(&[fp.clone()], &profs, &mats, &[ap2.clone()], 2.0, -67.0, Some(&ov), &[], 0).unwrap();
        assert_eq!(clean.changes[0].recommended_channel, 1);
        let obs = vec![
            ChannelObservation { host: String::new(), band: "2g".into(), channel: 1, frequency_mhz: 2412,
                noise_dbm: Some(-70.0), not_ours_util_pct: Some(60.0), noise_samples: 100, airtime_samples: 100 },
            ChannelObservation { host: String::new(), band: "2g".into(), channel: 5, frequency_mhz: 2432,
                noise_dbm: Some(-92.0), not_ours_util_pct: Some(2.0), noise_samples: 100, airtime_samples: 100 },
        ];
        let dirty = plan_channels_and_power_with_override(&[fp.clone()], &profs, &mats, &[ap2], 2.0, -67.0, Some(&ov), &obs, 7).unwrap();
        assert_eq!(dirty.changes[0].recommended_channel, 5, "planner must avoid noisy/busy channel 1");
        assert_eq!(dirty.changes[0].long_term_noise_dbm, Some(-92.0));
        assert_eq!(dirty.history_days, 7);
        assert_eq!(dirty.history_channels, 2);
        // An HE80 block is penalized by interference on any 20 MHz subchannel.
        let ap80 = ApRfInput { ap: "b".into(), floor: "1".into(), x: 5.0, y: 5.0, height_m: 3.0,
            azimuth_deg: None, elevation_deg: Some(-90.0), tx_power_dbm: 14.0, antenna_gain_dbi: 3.0, antenna_profile: None,
            band: "5g".into(), channel: None, htmode: Some("HE80".into()), country: Some("NL".into()),
            allowed_channels: vec![36, 52] };
        let mut ov5 = HashMap::new();
        ov5.insert("5g".to_string(), vec![36, 52]);
        let obs5 = vec![ChannelObservation { host: String::new(), band: "5g".into(), channel: 40, frequency_mhz: 5200,
            noise_dbm: Some(-72.0), not_ours_util_pct: Some(50.0), noise_samples: 100, airtime_samples: 100 }];
        let p80 = plan_channels_and_power_with_override(&[fp], &profs, &mats, &[ap80], 2.0, -67.0, Some(&ov5), &obs5, 7).unwrap();
        assert_eq!(p80.changes[0].recommended_channel, 52, "subchannel 40 interference must penalize the 36-48 HE80 block");
    }

    #[test]
    fn neighboring_aps_never_share_a_channel_and_2g_is_not_too_loud() {
        let profs: HashMap<String, WallProfile> = default_profiles().into_iter().map(|p| (p.name.clone(), p)).collect();
        let mats: HashMap<String, Material> = default_materials().into_iter().map(|m| (m.id.clone(), m)).collect();
        let fp = Floorplan { floor: "1".into(), site: String::new(), holes: vec![], name: "Ground".into(),
            width_m: 40.0, height_m: 20.0, image_svg: None, scale_m_per_unit: 1.0,
            scale_source: "explicit".into(), scale_confidence: 1.0, walls: vec![],
            ap_placements: vec![], areas: Vec::new(), default_wall_profile: None, default_wall_attenuation_db: 3.0,
            floor_attenuation_db: 12.0, z_m: Some(0.0) };
        let aps = vec![
            ApRfInput { ap: "a1".into(), floor: "1".into(), x: 10.0, y: 10.0, height_m: 3.0,
                azimuth_deg: None, elevation_deg: Some(-90.0), tx_power_dbm: 20.0, antenna_gain_dbi: 3.0, antenna_profile: None,
                band: "5g".into(), channel: None, htmode: Some("HE80".into()), country: Some("NL".into()),
                allowed_channels: vec![36, 52] },
            ApRfInput { ap: "a2".into(), floor: "1".into(), x: 16.0, y: 10.0, height_m: 3.0,
                azimuth_deg: None, elevation_deg: Some(-90.0), tx_power_dbm: 20.0, antenna_gain_dbi: 3.0, antenna_profile: None,
                band: "5g".into(), channel: None, htmode: Some("HE80".into()), country: Some("NL".into()),
                allowed_channels: vec![36, 52] },
        ];
        let obs = vec![ChannelObservation { host: String::new(), band: "5g".into(), channel: 36, frequency_mhz: 5180,
            noise_dbm: Some(-70.0), not_ours_util_pct: Some(50.0), noise_samples: 100, airtime_samples: 100 }];
        let plan = plan_channels_and_power_with_override(&[fp.clone()], &profs, &mats, &aps, 2.0, -67.0, None, &obs, 7).unwrap();
        let c1 = plan.changes.iter().find(|c| c.ap == "a1").map_or(36, |c| c.recommended_channel);
        let c2 = plan.changes.iter().find(|c| c.ap == "a2").map_or(52, |c| c.recommended_channel);
        assert_ne!(c1, c2, "neighboring APs must never share a channel");
        // 2.4 GHz power is capped relative to the same AP's 5 GHz power.
        let aps2 = vec![
            ApRfInput { ap: "dual".into(), floor: "1".into(), x: 10.0, y: 10.0, height_m: 3.0,
                azimuth_deg: None, elevation_deg: Some(-90.0), tx_power_dbm: 20.0, antenna_gain_dbi: 3.0, antenna_profile: None,
                band: "2g".into(), channel: None, htmode: Some("HE40".into()), country: Some("NL".into()),
                allowed_channels: vec![1, 5, 9, 13] },
            ApRfInput { ap: "dual".into(), floor: "1".into(), x: 10.0, y: 10.0, height_m: 3.0,
                azimuth_deg: None, elevation_deg: Some(-90.0), tx_power_dbm: 20.0, antenna_gain_dbi: 3.0, antenna_profile: None,
                band: "5g".into(), channel: None, htmode: Some("HE80".into()), country: Some("NL".into()),
                allowed_channels: vec![36, 52] },
        ];
        let plan2 = plan_channels_and_power_with_override(&[fp], &profs, &mats, &aps2, 4.0, -67.0, None, &[], 0).unwrap();
        let tx2 = plan2.changes.iter().find(|c| c.ap == "dual" && c.band == "2g").map_or(20.0, |c| c.recommended_txpower_dbm);
        let tx5 = plan2.changes.iter().find(|c| c.ap == "dual" && c.band == "5g").map_or(20.0, |c| c.recommended_txpower_dbm);
        assert!(tx2 <= tx5 - 5.0 + 0.01, "2.4GHz must not dominate 5GHz: tx2={tx2} tx5={tx5}");
    }

    #[test]
    fn neighboring_2g40_prefers_same_channel_reuse_over_partial_overlap() {
        let profs: HashMap<String, WallProfile> = default_profiles().into_iter().map(|p| (p.name.clone(), p)).collect();
        let mats: HashMap<String, Material> = default_materials().into_iter().map(|m| (m.id.clone(), m)).collect();
        let fp = Floorplan { floor: "1".into(), site: String::new(), holes: vec![], name: "Ground".into(),
            width_m: 40.0, height_m: 20.0, image_svg: None, scale_m_per_unit: 1.0,
            scale_source: "explicit".into(), scale_confidence: 1.0, walls: vec![],
            ap_placements: vec![], areas: Vec::new(), default_wall_profile: None, default_wall_attenuation_db: 3.0,
            floor_attenuation_db: 12.0, z_m: Some(0.0) };
        let mk_ap = |name: &str, x: f64, allowed: Vec<u32>| ApRfInput {
            ap: name.into(), floor: "1".into(), x, y: 10.0, height_m: 3.0,
            azimuth_deg: None, elevation_deg: Some(-90.0), tx_power_dbm: 20.0, antenna_gain_dbi: 3.0, antenna_profile: None,
            band: "2g".into(), channel: None, htmode: Some("HE40".into()),
            country: Some("NL".into()), allowed_channels: allowed,
        };
        // With only two overlapping 40 MHz blocks available, two neighboring
        // APs should reuse one block rather than offset by 20 MHz.
        let two = vec![mk_ap("a1", 10.0, vec![1, 5]), mk_ap("a2", 14.0, vec![1, 5])];
        let plan2 = plan_channels_and_power(&[fp.clone()], &profs, &mats, &two, 4.0, -67.0).unwrap();
        let ch = |plan: &RfPlan, ap: &str| plan.changes.iter().find(|c| c.ap == ap).map(|c| c.recommended_channel).unwrap();
        assert_eq!(ch(&plan2, "a1"), ch(&plan2, "a2"), "partial 20 MHz overlap must lose to same-channel reuse");

        // Three neighboring APs have two non-overlapping blocks plus one
        // partially-overlapping middle block; reuse a block instead of 1,5,9.
        let three = vec![
            mk_ap("a1", 10.0, vec![1, 5, 9, 13]),
            mk_ap("a2", 14.0, vec![1, 5, 9, 13]),
            mk_ap("a3", 18.0, vec![1, 5, 9, 13]),
        ];
        let plan3 = plan_channels_and_power(&[fp.clone()], &profs, &mats, &three, 4.0, -67.0).unwrap();
        let channels: Vec<u32> = ["a1", "a2", "a3"].iter().map(|a| ch(&plan3, a)).collect();
        for (i, j) in [(0, 1), (0, 2), (1, 2)] {
            let ov = channel_overlap_mhz("2g", channels[i], 40, Some("NL"), channels[j], 40, Some("NL"));
            assert!(ov == 0.0 || (ov - 40.0).abs() < 0.1,
                "planner chose partial 20 MHz overlap: {channels:?}");
        }
        assert_eq!(plan3.summary.overlapping_pairs_after, 1, "{channels:?}");

        // Existing channels must not trap the greedy pass on channel 5: with
        // every AP currently on 5, the planner should still discover the two
        // non-overlapping blocks and reuse one instead of putting all APs on 5.
        let mut stuck = three.clone();
        for ap in &mut stuck { ap.channel = Some(5); }
        let plan_stuck = plan_channels_and_power(&[fp.clone()], &profs, &mats, &stuck, 4.0, -67.0).unwrap();
        let stuck_channels: Vec<u32> = ["a1", "a2", "a3"].iter().map(|a| ch(&plan_stuck, a)).collect();
        assert!(stuck_channels.contains(&1) && stuck_channels.contains(&9), "{stuck_channels:?}");
        assert!(!stuck_channels.contains(&5), "{stuck_channels:?}");
        for (i, j) in [(0, 1), (0, 2), (1, 2)] {
            let ov = channel_overlap_mhz("2g", stuck_channels[i], 40, Some("NL"), stuck_channels[j], 40, Some("NL"));
            assert!(ov == 0.0 || (ov - 40.0).abs() < 0.1,
                "stuck plan has partial 20 MHz overlap: {stuck_channels:?}");
        }

        // Even when history makes channel 5 look best for the first AP, the
        // multi-start must escape the all-5 local optimum and use 1+9.
        let obs = vec![
            ChannelObservation { host: String::new(), band: "2g".into(), channel: 1, frequency_mhz: 2412,
                noise_dbm: Some(-60.0), not_ours_util_pct: Some(50.0), noise_samples: 100, airtime_samples: 100 },
            ChannelObservation { host: String::new(), band: "2g".into(), channel: 9, frequency_mhz: 2452,
                noise_dbm: Some(-60.0), not_ours_util_pct: Some(50.0), noise_samples: 100, airtime_samples: 100 },
        ];
        let mut history_stuck = three.clone();
        for ap in &mut history_stuck { ap.channel = Some(5); }
        let plan_history = plan_channels_and_power_with_override(
            &[fp.clone()], &profs, &mats, &history_stuck, 4.0, -67.0, None, &obs, 7).unwrap();
        let history_channels: Vec<u32> = ["a1", "a2", "a3"].iter().map(|a| ch(&plan_history, a)).collect();
        assert!(history_channels.contains(&1) && history_channels.contains(&9), "{history_channels:?}");
        assert!(!history_channels.contains(&5), "{history_channels:?}");
        for (i, j) in [(0, 1), (0, 2), (1, 2)] {
            let ov = channel_overlap_mhz("2g", history_channels[i], 40, Some("NL"), history_channels[j], 40, Some("NL"));
            assert!(ov == 0.0 || (ov - 40.0).abs() < 0.1,
                "history plan has partial 20 MHz overlap: {history_channels:?}");
        }

        // An already-optimal assignment should be preserved (mild preference
        // to keep the changeset small). Add a 5 GHz twin so the 2.4 GHz TX
        // power changes and all 2.4 GHz changes appear in the plan.
        let mut stable = three.clone();
        stable[0].channel = Some(9);
        stable[1].channel = Some(1);
        stable[2].channel = Some(9);
        stable.push(ApRfInput { ap: "a1".into(), floor: "1".into(), x: 10.0, y: 10.0, height_m: 3.0,
            azimuth_deg: None, elevation_deg: Some(-90.0), tx_power_dbm: 20.0, antenna_gain_dbi: 3.0, antenna_profile: None,
            band: "5g".into(), channel: None, htmode: Some("HE80".into()), country: Some("NL".into()),
            allowed_channels: vec![36, 52] });
        let plan_stable = plan_channels_and_power(&[fp], &profs, &mats, &stable, 4.0, -67.0).unwrap();
        let kept: Vec<u32> = ["a1", "a2", "a3"].iter().map(|a| {
            plan_stable.changes.iter()
                .find(|c| c.ap == *a && c.band == "2g")
                .map(|c| c.recommended_channel)
                .unwrap()
        }).collect();
        assert_eq!(kept, vec![9, 1, 9], "equivalent existing assignment must stay unchanged");
    }

    #[test]
    fn cross_floor_bleed_counts_slabs_and_uses_floor_holes() {
        let profs: HashMap<String, WallProfile> = default_profiles().into_iter().map(|p| (p.name.clone(), p)).collect();
        let mats: HashMap<String, Material> = default_materials().into_iter().map(|m| (m.id.clone(), m)).collect();
        let base = |floor: &str, z: f64, holes: Vec<FloorHole>| Floorplan {
            floor: floor.into(), site: String::new(), holes, name: floor.into(),
            width_m: 20.0, height_m: 10.0, image_svg: None, scale_m_per_unit: 1.0,
            scale_source: "explicit".into(), scale_confidence: 1.0, walls: vec![],
            ap_placements: vec![], areas: Vec::new(), default_wall_profile: None, default_wall_attenuation_db: 3.0,
            floor_attenuation_db: 12.0, z_m: Some(z),
        };
        let aps = vec![ApRfInput { ap: "lower".into(), floor: "0".into(), x: 10.0, y: 5.0, height_m: 3.0,
            azimuth_deg: None, elevation_deg: Some(-90.0), tx_power_dbm: 20.0, antenna_gain_dbi: 3.0, antenna_profile: None,
            band: "5g".into(), channel: Some(36), htmode: Some("HE80".into()), country: Some("NL".into()),
            allowed_channels: vec![] }];
        let solid = base("1", 3.6, vec![]);
        let solid_sim = simulate("1", "5g", 2.0, &[base("0", 0.0, vec![]), solid.clone()], &profs, &mats, &aps, -67.0).unwrap();
        let solid_pt = solid_sim.points.iter().find(|p| (p.x - 10.0).abs() < 1.1 && (p.y - 5.0).abs() < 1.1).unwrap();
        let solid_sig = solid_pt.signal_dbm.expect("cross-floor signal must exist");
        assert!(solid_sig > -100.0, "adjacent floor must bleed, got {solid_sig}");
        let hole = FloorHole { points: vec![
            Point2 { x: 8.0, y: 3.0 }, Point2 { x: 12.0, y: 3.0 },
            Point2 { x: 12.0, y: 7.0 }, Point2 { x: 8.0, y: 7.0 },
        ] };
        let open = base("1", 3.6, vec![hole]);
        let open_sim = simulate("1", "5g", 2.0, &[base("0", 0.0, vec![]), open], &profs, &mats, &aps, -67.0).unwrap();
        let open_pt = open_sim.points.iter().find(|p| (p.x - 10.0).abs() < 1.1 && (p.y - 5.0).abs() < 1.1).unwrap();
        let open_sig = open_pt.signal_dbm.expect("hole signal must exist");
        assert!((open_sig - solid_sig - 12.0).abs() < 0.5,
            "floor hole must skip one slab attenuation: solid {solid_sig} open {open_sig}");
    }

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
        assert!(metal.attenuation_db > 0.0 && metal.attenuation_db < 20.0,
            "metalstud must not behave like a continuous metal sheet: {}", metal.attenuation_db);
        assert!(brick.attenuation_db < concrete.attenuation_db, "brick {} concrete {}", brick.attenuation_db, concrete.attenuation_db);
        assert!(glass.attenuation_db < lowe.attenuation_db, "glass {} lowe {}", glass.attenuation_db, lowe.attenuation_db);
        // ITU-R P.2040 materials are frequency dependent: glass loss rises with frequency.
        let g24 = wall_response(&profs["glass"], &mats, 2.437e9);
        let g6 = wall_response(&profs["glass"], &mats, 6.115e9);
        assert!(g6.attenuation_db > g24.attenuation_db, "glass must be frequency dependent: {} vs {}", g24.attenuation_db, g6.attenuation_db);
    }

    #[test]
    fn material_explicit_refractive_index_and_absorption_are_used() {
        let mats: HashMap<String, Material> = default_materials().into_iter().map(|m| (m.id.clone(), m)).collect();
        let profs: HashMap<String, WallProfile> = default_profiles().into_iter().map(|p| (p.name.clone(), p)).collect();
        let custom_mat = Material {
            id: "custom".into(), name: "custom".into(),
            refractive_index: Some(2.0), absorption_coefficient_np_per_m: Some(25.0),
            conductivity_s_per_m: 0.0, epsilon_r: None, loss_tangent: None,
            permittivity_a: None, permittivity_b: None, conductivity_c: None, conductivity_d: None,
        };
        let mut mats_custom = mats.clone(); mats_custom.insert("custom".into(), custom_mat);
        let custom = WallProfile {
            name: "custom".into(), description: String::new(),
            layers: vec![WallLayer { material: "custom".into(), thickness_m: 0.1 }],
            parallel_paths: vec![],
        };
        let resp = wall_response(&custom, &mats_custom, 5.5e9);
        // absorption alpha=25 Np/m over 0.1 m is >= 10.86 dB, plus interface reflection
        let expected_abs_db = 10.0 * (25.0f64 * 0.1).exp().log10();
        assert!(resp.attenuation_db >= expected_abs_db - 0.05, "{} vs {}", resp.attenuation_db, expected_abs_db);
        assert!(resp.transmittance > 0.0 && resp.transmittance < 1.0);
        // custom material n=2, alpha=10: validate and response
        let m = Material {
            id: "m".into(), name: "m".into(),
            refractive_index: Some(2.0), absorption_coefficient_np_per_m: Some(10.0),
            conductivity_s_per_m: 0.0, epsilon_r: None, loss_tangent: None, permittivity_a: None, permittivity_b: None, conductivity_c: None, conductivity_d: None,
        };
        validate_material(&m).unwrap();
        let mut m2 = mats.clone(); m2.insert("m".into(), m);
        let p = WallProfile { name: "p".into(), description: String::new(), layers: vec![WallLayer { material: "m".into(), thickness_m: 0.1 }], parallel_paths: vec![] };
        let r = wall_response(&p, &m2, 5.5e9);
        let min_db = 10.0 * (10.0f64 * 0.1).exp().log10();
        assert!(r.attenuation_db >= min_db - 0.05, "{} vs {}", r.attenuation_db, min_db);
        // all default materials expose either ITU frequency-dependent parameters or explicit n/alpha
        assert!(mats.values().all(|m| (m.refractive_index.is_some() && m.absorption_coefficient_np_per_m.is_some())
            || (m.permittivity_a.is_some() && m.permittivity_b.is_some() && m.conductivity_c.is_some() && m.conductivity_d.is_some())));
        let _ = &profs;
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
    fn synthetic_office_stack_svgs_match_full_sheet_truth() {
        let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../tests/wavetail-stacked-offices");
        let mut svgs: Vec<_> = std::fs::read_dir(base.join("svg")).unwrap()
            .filter_map(std::result::Result::ok)
            .map(|e| e.path())
            .filter(|p| p.extension().and_then(|x| x.to_str()) == Some("svg"))
            .collect();
        svgs.sort();
        assert_eq!(svgs.len(), 9, "synthetic office stack fixtures missing");
        for path in svgs {
            let svg = std::fs::read_to_string(&path).unwrap();
            let truth_name = path.file_stem().unwrap().to_string_lossy().to_string() + ".json";
            let truth_path = base.join("truth").join(truth_name);
            let truth: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&truth_path).unwrap()).unwrap();
            let tr = trace_svg(&svg, None, None, None).unwrap();
            assert!((tr.width_m - 32.0).abs() < 1e-6, "{} width {}", path.display(), tr.width_m);
            assert!((tr.height_m - 22.0).abs() < 1e-6, "{} height {}", path.display(), tr.height_m);
            assert!((tr.scale_m_per_unit - 0.001).abs() < 1e-9, "{} scale {}", path.display(), tr.scale_m_per_unit);
            let truth_walls = truth["wall_segments"].as_array().unwrap();
            assert_eq!(tr.walls.len(), truth_walls.len(), "{} wall count", path.display());
            let mut got: Vec<[i64; 4]> = tr.walls.iter().map(|w| [
                (w.start.x * 1000.0).round() as i64, (w.start.y * 1000.0).round() as i64,
                (w.end.x * 1000.0).round() as i64, (w.end.y * 1000.0).round() as i64,
            ]).collect();
            let mut expected_profiles: HashMap<[i64; 4], &str> = HashMap::new();
            let mut want: Vec<[i64; 4]> = truth_walls.iter().map(|w| {
                let c = w["centerline_mm"].as_array().unwrap();
                let p0 = c[0].as_array().unwrap(); let p1 = c[1].as_array().unwrap();
                let key = [p0[0].as_i64().unwrap(), p0[1].as_i64().unwrap(), p1[0].as_i64().unwrap(), p1[1].as_i64().unwrap()];
                let profile = match w["assembly"].as_str().unwrap() {
                    "outer" => "brick",
                    "ext-glass" => "low_e_glazing",
                    "core" => "concrete",
                    "int-glass" => "glass",
                    "partition" => "metalstud_rockwool_gypsum",
                    other => panic!("unknown truth assembly {other}"),
                };
                expected_profiles.insert(key, profile);
                expected_profiles.insert([key[2], key[3], key[0], key[1]], profile);
                key
            }).collect();
            got.sort_unstable(); want.sort_unstable();
            assert_eq!(got, want, "{} wall centerlines differ from truth", path.display());
            for w in &tr.walls {
                let key = [
                    (w.start.x * 1000.0).round() as i64, (w.start.y * 1000.0).round() as i64,
                    (w.end.x * 1000.0).round() as i64, (w.end.y * 1000.0).round() as i64,
                ];
                let expected = expected_profiles.get(&key).copied().unwrap_or_else(|| panic!("{} wall {key:?} not in truth", path.display()));
                assert_eq!(w.profile.as_deref(), Some(expected), "{} wall {key:?} guessed wrong profile", path.display());
            }
        }
    }

    #[test]
    fn antenna_profiles_shape_pattern_and_defaults() {
        assert_eq!(AntennaProfile::parse("ceiling"), Some(AntennaProfile::CeilingOmni));
        assert_eq!(AntennaProfile::parse("ceiling-omni"), Some(AntennaProfile::CeilingOmni));
        assert_eq!(AntennaProfile::parse("omni"), Some(AntennaProfile::Omni));
        assert_eq!(AntennaProfile::parse("panel"), Some(AntennaProfile::WallPanel));
        assert_eq!(AntennaProfile::parse("wall-panel"), Some(AntennaProfile::WallPanel));
        assert_eq!(AntennaProfile::parse("directional"), Some(AntennaProfile::Directional));
        assert_eq!(AntennaProfile::parse("bogus"), None);
        crate::assert_f64_eq!(AntennaProfile::CeilingOmni.default_gain_dbi(), 3.0);
        crate::assert_f64_eq!(AntennaProfile::Omni.default_gain_dbi(), 3.0);
        crate::assert_f64_eq!(AntennaProfile::WallPanel.default_gain_dbi(), 6.0);
        crate::assert_f64_eq!(AntennaProfile::Directional.default_gain_dbi(), 8.0);
        crate::assert_f64_eq!(AntennaProfile::WallPanel.default_elevation_deg(), 0.0);
        crate::assert_f64_eq!(AntennaProfile::CeilingOmni.default_elevation_deg(), -90.0);

        // North-facing (azimuth 0): straight ahead is 0 dB, 45° off-axis is
        // attenuated, behind is limited by front-to-back.
        let front = facing_penalty(Some("wall-panel"), Some(0.0), Some(0.0), 0.0, -1.0, 0.0);
        let off45 = facing_penalty(Some("wall-panel"), Some(0.0), Some(0.0), std::f64::consts::FRAC_1_SQRT_2, -std::f64::consts::FRAC_1_SQRT_2, 0.0);
        let behind = facing_penalty(Some("wall-panel"), Some(0.0), Some(0.0), 0.0, 1.0, 0.0);
        assert!(front < 0.01, "boresight loss {front}");
        assert!((off45 - 3.0).abs() < 0.5, "wall-panel 45° loss {off45}");
        assert!((behind - 20.0).abs() < 0.01, "wall-panel rear loss {behind}");
        let dir45 = facing_penalty(Some("directional"), Some(0.0), Some(0.0), std::f64::consts::FRAC_1_SQRT_2, -std::f64::consts::FRAC_1_SQRT_2, 0.0);
        assert!(dir45 > off45 + 5.0, "directional must be narrower: {dir45} vs {off45}");
        crate::assert_f64_eq!(facing_penalty(Some("omni"), Some(90.0), Some(0.0), 1.0, 0.0, 0.0), 0.0);
        crate::assert_f64_eq!(facing_penalty(Some("ceiling-omni"), Some(90.0), Some(-90.0), 1.0, 0.0, 0.0), 0.0);

        let fp = Floorplan {
            floor: "1".into(), site: String::new(), holes: vec![], name: "Ground".into(),
            width_m: 20.0, height_m: 10.0, image_svg: None, scale_m_per_unit: 1.0,
            scale_source: "explicit".into(), scale_confidence: 1.0, walls: vec![],
            ap_placements: vec![ApPlacement {
                ap: "panel".into(), x: 2.0, y: 5.0, height_m: 3.0,
                facing_deg: None, azimuth_deg: None, elevation_deg: None,
                tx_power_dbm: None, antenna_gain_dbi: None,
                antenna_profile: Some("wall-panel".into()),
            }],
            areas: Vec::new(), default_wall_profile: None, default_wall_attenuation_db: 3.0,
            floor_attenuation_db: 12.0, z_m: Some(0.0),
        };
        assert!(fp.validate().unwrap_err().contains("requires azimuth"));
        let mut good = fp;
        good.ap_placements[0].azimuth_deg = Some(90.0);
        good.validate().unwrap();
    }

    #[test]
    fn floorplan_validation_and_override_profile() {
        let fp = Floorplan {
            floor: "1".into(), site: String::new(), holes: vec![], name: "Ground".into(), width_m: 20.0, height_m: 10.0,
            image_svg: None, scale_m_per_unit: 0.1, scale_source: "explicit".into(), scale_confidence: 1.0,
            walls: vec![Wall { id: "w1".into(), start: Point2 { x: 5.0, y: 0.0 }, end: Point2 { x: 5.0, y: 10.0 }, profile: Some("brick".into()), attenuation_db: None }],
            ap_placements: vec![ApPlacement { ap: "ap1".into(), x: 2.0, y: 5.0, height_m: 3.0, facing_deg: None, azimuth_deg: Some(90.0), elevation_deg: Some(-90.0), tx_power_dbm: None, antenna_gain_dbi: None, antenna_profile: None }],
            areas: Vec::new(),
            default_wall_profile: Some("wood_gypsum".into()), default_wall_attenuation_db: 3.0, floor_attenuation_db: 12.0, z_m: Some(0.0),
        };
        fp.validate().unwrap();
        let mut bad = fp.clone();
        bad.width_m = 0.0;
        assert!(bad.validate().is_err());
    }

    #[test]
    fn helmholtz_2d_handles_all_default_wall_profiles() {
        let mats: HashMap<String, Material> = default_materials().into_iter().map(|m| (m.id.clone(), m)).collect();
        let profs: HashMap<String, WallProfile> = default_profiles().into_iter().map(|p| (p.name.clone(), p)).collect();
        for pname in ["wood_gypsum", "metalstud_rockwool_gypsum", "brick", "concrete", "glass", "low_e_glazing"] {
            let fp = Floorplan {
                floor: "1".into(), site: String::new(), holes: vec![], name: "Ground".into(), width_m: 12.0, height_m: 8.0,
                image_svg: None, scale_m_per_unit: 1.0, scale_source: "explicit".into(), scale_confidence: 1.0,
                walls: vec![Wall { id: "w1".into(), start: Point2 { x: 6.0, y: 0.0 }, end: Point2 { x: 6.0, y: 8.0 }, profile: Some(pname.into()), attenuation_db: None }],
                ap_placements: vec![], areas: Vec::new(), default_wall_profile: None, default_wall_attenuation_db: 3.0,
                floor_attenuation_db: 12.0, z_m: Some(0.0),
            };
            let aps = vec![ApRfInput {
                ap: "ap1".into(), floor: "1".into(), x: 2.0, y: 4.0, height_m: 3.0,
                azimuth_deg: None, elevation_deg: None, tx_power_dbm: 20.0, antenna_gain_dbi: 3.0, antenna_profile: None,
                band: "5g".into(), channel: Some(36), htmode: None, country: None, allowed_channels: vec![],
            }];
            let sim = simulate("1", "5g", 1.0, &[fp], &profs, &mats, &aps, -67.0).unwrap();
            assert_eq!(sim.method, "fdtd_2d");
            assert!(sim.points.iter().all(|p| p.signal_dbm.is_none_or(f64::is_finite)), "profile {pname} produced non-finite field");
        }
    }

    #[test]
    fn floorplan_json_serializes_millimetres_and_reads_legacy_metres() {
        let fp = Floorplan {
            floor: "1".into(), site: "s".into(),
            holes: vec![FloorHole { points: vec![Point2 { x: 1.25, y: 2.5 }, Point2 { x: 2.5, y: 2.5 }, Point2 { x: 2.5, y: 3.75 }] }],
            name: "Ground".into(), width_m: 12.5, height_m: 8.0, image_svg: None,
            scale_m_per_unit: 0.002, scale_source: "explicit".into(), scale_confidence: 1.0,
            walls: vec![Wall { id: "w1".into(), start: Point2 { x: 1.25, y: 2.5 }, end: Point2 { x: 3.75, y: 2.5 }, profile: None, attenuation_db: None }],
            ap_placements: vec![ApPlacement { ap: "a1".into(), x: 1.25, y: 2.5, height_m: 3.2, facing_deg: None, azimuth_deg: None, elevation_deg: None, tx_power_dbm: None, antenna_gain_dbi: None, antenna_profile: None }],
            areas: vec![AreaPolygon { area: "lobby".into(), points: vec![Point2 { x: 1.25, y: 2.5 }, Point2 { x: 2.5, y: 2.5 }, Point2 { x: 2.5, y: 3.75 }] }],
            default_wall_profile: None, default_wall_attenuation_db: 3.0, floor_attenuation_db: 12.0, z_m: Some(3.6),
        };
        let v = serde_json::to_value(&fp).unwrap();
        assert_eq!(v["width_mm"], 12500);
        assert_eq!(v["height_mm"], 8000);
        assert_eq!(v["scale_mm_per_unit"], 2.0);
        assert_eq!(v["z_mm"], 3600);
        assert_eq!(v["walls"][0]["start"]["x"], 1250);
        assert_eq!(v["walls"][0]["start"]["y"], 2500);
        assert_eq!(v["ap_placements"][0]["x"], 1250);
        assert_eq!(v["ap_placements"][0]["height_mm"], 3200);
        assert_eq!(v["areas"][0]["points"][2]["y"], 3750);
        assert_eq!(v["holes"][0]["points"][0]["x"], 1250);
        let roundtrip: Floorplan = serde_json::from_value(v).unwrap();
        assert!((roundtrip.width_m - 12.5).abs() < 1e-9);
        assert!((roundtrip.height_m - 8.0).abs() < 1e-9);
        assert!((roundtrip.scale_m_per_unit - 0.002).abs() < 1e-12);
        assert_eq!(roundtrip.z_m, Some(3.6));
        assert!((roundtrip.walls[0].end.x - 3.75).abs() < 1e-9);
        assert!((roundtrip.ap_placements[0].height_m - 3.2).abs() < 1e-9);
        assert!((roundtrip.areas[0].points[0].y - 2.5).abs() < 1e-9);

        let legacy = serde_json::json!({
            "floor": "1", "name": "Old", "width_m": 12.5, "height_m": 8.0,
            "scale_m_per_unit": 0.002, "scale_source": "explicit", "scale_confidence": 1.0,
            "z_m": 3.6,
            "walls": [{"id": "w1", "start": {"x": 1.25, "y": 2.5}, "end": {"x": 3.75, "y": 2.5}}],
            "ap_placements": [{"ap": "a1", "x": 1.25, "y": 2.5, "height_m": 3.2}],
            "areas": [{"area": "lobby", "points": [{"x": 1.25, "y": 2.5}, {"x": 2.5, "y": 2.5}, {"x": 2.5, "y": 3.75}]}],
            "holes": [{"points": [{"x": 1.25, "y": 2.5}, {"x": 2.5, "y": 2.5}, {"x": 2.5, "y": 3.75}]}]
        });
        let parsed: Floorplan = serde_json::from_value(legacy).unwrap();
        assert!((parsed.width_m - 12.5).abs() < 1e-9);
        assert!((parsed.walls[0].start.x - 1.25).abs() < 1e-9);
        assert!((parsed.ap_placements[0].height_m - 3.2).abs() < 1e-9);
        assert!((parsed.areas[0].points[2].y - 3.75).abs() < 1e-9);
        assert!((parsed.holes[0].points[0].y - 2.5).abs() < 1e-9);
        assert_eq!(parsed.z_m, Some(3.6));
    }

    #[test]
    fn helmholtz_absorption_damps_field_behind_wall() {
        let mut mats: HashMap<String, Material> = default_materials().into_iter().map(|m| (m.id.clone(), m)).collect();
        let m = |id: &str, alpha: f64| Material {
            id: id.into(), name: id.into(),
            refractive_index: Some(2.0), absorption_coefficient_np_per_m: Some(alpha),
            conductivity_s_per_m: 0.0, epsilon_r: None, loss_tangent: None, permittivity_a: None, permittivity_b: None, conductivity_c: None, conductivity_d: None,
        };
        mats.insert("lossless".into(), m("lossless", 0.0));
        mats.insert("lossy".into(), m("lossy", 20.0));
        let profile = |name: &str, material: &str| WallProfile {
            name: name.into(), description: String::new(),
            layers: vec![WallLayer { material: material.into(), thickness_m: 0.2 }],
            parallel_paths: vec![],
        };
        let mut profs: HashMap<String, WallProfile> = default_profiles().into_iter().map(|p| (p.name.clone(), p)).collect();
        profs.insert("lossless_wall".into(), profile("lossless_wall", "lossless"));
        profs.insert("lossy_wall".into(), profile("lossy_wall", "lossy"));
        let fp_for = |pname: &str| Floorplan {
            floor: "1".into(), site: String::new(), holes: vec![], name: "Ground".into(), width_m: 12.0, height_m: 8.0,
            image_svg: None, scale_m_per_unit: 1.0, scale_source: "explicit".into(), scale_confidence: 1.0,
            walls: vec![Wall { id: "w1".into(), start: Point2 { x: 6.0, y: 0.0 }, end: Point2 { x: 6.0, y: 8.0 }, profile: Some(pname.into()), attenuation_db: None }],
            ap_placements: vec![], areas: Vec::new(), default_wall_profile: None, default_wall_attenuation_db: 3.0,
            floor_attenuation_db: 12.0, z_m: Some(0.0),
        };
        let aps = vec![ApRfInput {
            ap: "ap1".into(), floor: "1".into(), x: 2.0, y: 4.0, height_m: 3.0,
            azimuth_deg: None, elevation_deg: None, tx_power_dbm: 20.0, antenna_gain_dbi: 3.0, antenna_profile: None,
            band: "5g".into(), channel: Some(36), htmode: None, country: None, allowed_channels: vec![],
        }];
        let avg_behind = |pname: &str| {
            let sim = simulate("1", "5g", 1.0, &[fp_for(pname)], &profs, &mats, &aps, -67.0).unwrap();
            let vals: Vec<f64> = sim.points.iter().filter(|p| p.x > 7.0).filter_map(|p| p.signal_dbm).collect();
            assert!(!vals.is_empty());
            vals.iter().sum::<f64>() / vals.len() as f64
        };
        let lossless = avg_behind("lossless_wall");
        let lossy = avg_behind("lossy_wall");
        assert!(lossy < lossless - 2.0, "absorption did not damp field: lossless {lossless:.2} dBm, lossy {lossy:.2} dBm");
    }

    #[test]
    fn simulate_can_isolate_one_ap_field() {
        let mats: HashMap<String, Material> = default_materials().into_iter().map(|m| (m.id.clone(), m)).collect();
        let profs: HashMap<String, WallProfile> = default_profiles().into_iter().map(|p| (p.name.clone(), p)).collect();
        let fp = Floorplan {
            floor: "1".into(), site: String::new(), holes: vec![], name: "Ground".into(), width_m: 12.0, height_m: 8.0,
            image_svg: None, scale_m_per_unit: 1.0, scale_source: "explicit".into(), scale_confidence: 1.0,
            walls: vec![], ap_placements: vec![], areas: Vec::new(), default_wall_profile: None, default_wall_attenuation_db: 3.0,
            floor_attenuation_db: 12.0, z_m: Some(0.0),
        };
        let aps = vec![
            ApRfInput { ap: "ap1".into(), floor: "1".into(), x: 2.0, y: 4.0, height_m: 3.0, azimuth_deg: None, elevation_deg: None, tx_power_dbm: 15.0, antenna_gain_dbi: 3.0, antenna_profile: None, band: "5g".into(), channel: Some(36), htmode: None, country: None, allowed_channels: vec![] },
            ApRfInput { ap: "ap2".into(), floor: "1".into(), x: 10.0, y: 4.0, height_m: 3.0, azimuth_deg: None, elevation_deg: None, tx_power_dbm: 15.0, antenna_gain_dbi: 3.0, antenna_profile: None, band: "5g".into(), channel: Some(40), htmode: None, country: None, allowed_channels: vec![] },
        ];
        let sim = simulate_with_filter("1", "5g", 2.0, &[fp], &profs, &mats, &aps, -67.0, Some("ap2")).unwrap();
        assert_eq!(sim.per_ap.len(), 1);
        assert_eq!(sim.per_ap[0].ap, "ap2");
        assert!(sim.points.iter().all(|p| p.best_ap.as_deref() == Some("ap2")));
    }

    #[test]
    fn fdtd_coverage_matches_helmholtz_solver() {
        let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../tests/wavetail-stacked-offices");
        let svg = std::fs::read_to_string(base.join("svg/06-thin-frame.svg")).unwrap();
        let tr = trace_svg(&svg, None, None, None).unwrap();
        let fp = Floorplan { floor: "6".into(), site: String::new(), holes: vec![], name: "Sixth".into(), width_m: tr.width_m, height_m: tr.height_m, image_svg: None, scale_m_per_unit: tr.scale_m_per_unit, scale_source: tr.scale_source.clone(), scale_confidence: tr.scale_confidence, walls: tr.walls.clone(), ap_placements: vec![], areas: Vec::new(), default_wall_profile: None, default_wall_attenuation_db: 6.0, floor_attenuation_db: 12.0, z_m: Some(21.6) };
        let fp_free = Floorplan { walls: vec![], ..fp.clone() };
        let profs: HashMap<String, WallProfile> = default_profiles().into_iter().map(|p| (p.name.clone(), p)).collect();
        let mats: HashMap<String, Material> = default_materials().into_iter().map(|m| (m.id.clone(), m)).collect();
        let aps = vec![
            ApRfInput { ap: "ap2".into(), floor: "6".into(), x: 26.87, y: 4.18, height_m: 3.0, azimuth_deg: Some(0.0), elevation_deg: Some(-90.0), tx_power_dbm: 20.0, antenna_gain_dbi: 3.0, antenna_profile: None, band: "5g".into(), channel: None, htmode: None, country: None, allowed_channels: vec![] },
            ApRfInput { ap: "ap3".into(), floor: "6".into(), x: 9.80, y: 10.67, height_m: 3.0, azimuth_deg: Some(0.0), elevation_deg: Some(-90.0), tx_power_dbm: 20.0, antenna_gain_dbi: 3.0, antenna_profile: None, band: "5g".into(), channel: None, htmode: None, country: None, allowed_channels: vec![] },
            ApRfInput { ap: "ap1".into(), floor: "6".into(), x: 2.70, y: 16.36, height_m: 3.0, azimuth_deg: Some(0.0), elevation_deg: Some(-90.0), tx_power_dbm: 20.0, antenna_gain_dbi: 3.0, antenna_profile: None, band: "5g".into(), channel: None, htmode: None, country: None, allowed_channels: vec![] },
        ];
        let sim = simulate("6", "5g", 0.5, &[fp.clone()], &profs, &mats, &aps, -67.0).unwrap();
        let run = |wave: &WaveGrid, src: usize| -> Vec<f64> {
            let cell_count = wave.cols * wave.rows;
            let mut field = vec![0.0f64; cell_count]; let mut prev = vec![0.0f64; cell_count]; let mut next = vec![0.0f64; cell_count];
            let c0 = 0.299_792_458_f64;
            let c2 = (c0 * wave.dt_ns / wave.step_m).powi(2);
            let coeff: Vec<f64> = wave.n2.iter().map(|n2_value| c2 / f64::from(*n2_value).max(0.25)).collect();
            let damp: Vec<f64> = wave.damping.iter().map(|damp_value| f64::from(*damp_value).clamp(0.02, 1.0)).collect();
            let mut sum = vec![0.0f64; cell_count]; let mut cnt = 0usize;
            for step in 0..wave.max_steps {
                let time_ns = step as f64 * wave.dt_ns;
                let src_amp = 0.5 * c2 * (wave.omega_rad_per_ns * time_ns).sin() * (time_ns / 2.0).min(1.0);
                for row in 0..wave.rows { for col in 0..wave.cols {
                    let cell = row * wave.cols + col;
                    let mut lap = -4.0 * field[cell];
                    if col > 0 { lap += field[cell - 1]; }
                    if col + 1 < wave.cols { lap += field[cell + 1]; }
                    if row > 0 { lap += field[cell - wave.cols]; }
                    if row + 1 < wave.rows { lap += field[cell + wave.cols]; }
                    let mut value = (2.0 * field[cell] - prev[cell] + coeff[cell] * lap) * damp[cell];
                    if cell == src { value += src_amp; }
                    next[cell] = value;
                }}
                std::mem::swap(&mut prev, &mut field);
                std::mem::swap(&mut field, &mut next);
                if step * 5 >= wave.max_steps * 4 {
                    for cell in 0..cell_count { sum[cell] += field[cell] * field[cell]; }
                    cnt += 1;
                }
            }
            sum.into_iter().map(|v| (v / cnt as f64).sqrt()).collect()
        };
        let w_wall = build_wave_grid("6", "5g", 0.5, &[fp], &profs, &mats, &aps, None).unwrap();
        let w_free = build_wave_grid("6", "5g", 0.5, &[fp_free], &profs, &mats, &aps, None).unwrap();
        let mut best = vec![f64::NEG_INFINITY; sim.points.len()];
        for (ai, ap) in aps.iter().enumerate() {
            let aw = run(&w_wall, w_wall.sources[ai]);
            let af = run(&w_free, w_free.sources[ai]);
            let eirp = ap.tx_power_dbm + ap.antenna_gain_dbi;
            for (cell_idx, point) in sim.points.iter().enumerate() {
                let ratio = (aw[cell_idx] / af[cell_idx].max(1e-12)).max(1e-6);
                let excess = (-20.0 * ratio.log10()).clamp(-6.0, 120.0);
                let dist = ((point.x - ap.x).powi(2) + (point.y - ap.y).powi(2) + (ap.height_m - 1.0).powi(2)).sqrt().max(0.5);
                let sig = eirp - fspl_db(dist, 5.5e9) - excess;
                if sig > best[cell_idx] { best[cell_idx] = sig; }
            }
        }
        let mut diff_sum = 0.0; let mut cnt = 0; let mut corr_x = 0.0; let mut corr_y = 0.0; let mut corr_xx = 0.0; let mut corr_yy = 0.0; let mut corr_xy = 0.0;
        for (cell_idx, point) in sim.points.iter().enumerate() {
            if let Some(point_signal) = point.signal_dbm {
                let delta = best[cell_idx] - point_signal; diff_sum += delta.abs(); cnt += 1;
                corr_x += point_signal; corr_y += best[cell_idx]; corr_xx += point_signal*point_signal; corr_yy += best[cell_idx]*best[cell_idx]; corr_xy += point_signal*best[cell_idx];
            }
        }
        let count_f = f64::from(cnt);
        let corr = (corr_xy - corr_x*corr_y/count_f) / (((corr_xx - corr_x*corr_x/count_f)*(corr_yy - corr_y*corr_y/count_f)).sqrt().max(1e-9));
        assert!(corr > 0.90, "FDTD coverage correlation with Helmholtz too low: {corr:.3}");
        assert!(diff_sum / count_f < 4.0, "FDTD coverage differs from Helmholtz by {:.2} dB average", diff_sum / count_f);
    }

    #[test]
    fn synthetic_office_floor_helmholtz_converges() {
        let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../tests/wavetail-stacked-offices");
        let svg = std::fs::read_to_string(base.join("svg/08-thin-frame.svg")).unwrap();
        let tr = trace_svg(&svg, None, None, None).unwrap();
        let fp = Floorplan {
            floor: "8".into(), site: String::new(), holes: vec![], name: "Eighth".into(), width_m: tr.width_m, height_m: tr.height_m,
            image_svg: None, scale_m_per_unit: tr.scale_m_per_unit, scale_source: tr.scale_source.clone(),
            scale_confidence: tr.scale_confidence, walls: tr.walls.clone(), ap_placements: vec![],
            areas: Vec::new(),
            default_wall_profile: None, default_wall_attenuation_db: 6.0, floor_attenuation_db: 12.0, z_m: Some(28.8),
        };
        let profs: HashMap<String, WallProfile> = default_profiles().into_iter().map(|p| (p.name.clone(), p)).collect();
        let mats: HashMap<String, Material> = default_materials().into_iter().map(|m| (m.id.clone(), m)).collect();
        let aps = vec![
            ApRfInput { ap: "ap2".into(), floor: "8".into(), x: 4.5386, y: 17.2829, height_m: 3.0, azimuth_deg: Some(0.0), elevation_deg: Some(-90.0), tx_power_dbm: 20.0, antenna_gain_dbi: 3.0, antenna_profile: None, band: "5g".into(), channel: None, htmode: None, country: None, allowed_channels: vec![] },
            ApRfInput { ap: "ap3".into(), floor: "8".into(), x: 27.8433, y: 17.2993, height_m: 3.0, azimuth_deg: Some(0.0), elevation_deg: Some(-90.0), tx_power_dbm: 20.0, antenna_gain_dbi: 3.0, antenna_profile: None, band: "5g".into(), channel: None, htmode: None, country: None, allowed_channels: vec![] },
            ApRfInput { ap: "ap1".into(), floor: "8".into(), x: 18.5346, y: 4.3927, height_m: 3.0, azimuth_deg: Some(0.0), elevation_deg: Some(-90.0), tx_power_dbm: 20.0, antenna_gain_dbi: 3.0, antenna_profile: None, band: "5g".into(), channel: None, htmode: None, country: None, allowed_channels: vec![] },
        ];
        let sim = simulate("8", "5g", 0.5, &[fp.clone()], &profs, &mats, &aps, -67.0).expect("synthetic floor simulation must converge");
        assert_eq!(sim.method, "fdtd_2d");
        assert!(sim.covered_cells > 0, "expected coverage, got {}/{}", sim.covered_cells, sim.total_cells);
        let wave = build_wave_grid("8", "5g", 0.5, &[fp], &profs, &mats, &aps, None).unwrap();
        assert_eq!(wave.sources.len(), 3);
        assert_eq!(wave.source_channels.len(), 3);
        assert!(wave.dt_ns > 0.0 && wave.dt_ns * wave.max_steps as f64 >= 99.0);
        assert!(wave.n2.iter().all(|v| v.is_finite() && *v > 0.0));
        assert!(wave.damping.iter().all(|v| *v >= 0.02 && *v <= 1.0));
        assert!(wave.damping.iter().any(|v| *v < 0.99), "walls/sponge must damp the wave");
    }

    #[test]
    fn simulation_detects_wall_shadow_and_plan_reduces_blind_spots() {
        let mats: HashMap<String, Material> = default_materials().into_iter().map(|m| (m.id.clone(), m)).collect();
        let profs: HashMap<String, WallProfile> = default_profiles().into_iter().map(|p| (p.name.clone(), p)).collect();
        let fp = Floorplan {
            floor: "1".into(), site: String::new(), holes: vec![], name: "Ground".into(), width_m: 20.0, height_m: 10.0,
            image_svg: None, scale_m_per_unit: 1.0, scale_source: "explicit".into(), scale_confidence: 1.0,
            walls: vec![Wall { id: "w1".into(), start: Point2 { x: 10.0, y: 0.0 }, end: Point2 { x: 10.0, y: 10.0 }, profile: Some("concrete".into()), attenuation_db: None }],
            ap_placements: vec![],
            areas: Vec::new(),
            default_wall_profile: Some("wood_gypsum".into()), default_wall_attenuation_db: 3.0, floor_attenuation_db: 12.0, z_m: Some(0.0),
        };
        let aps = vec![
            ApRfInput { ap: "ap1".into(), floor: "1".into(), x: 3.0, y: 5.0, height_m: 3.0, azimuth_deg: Some(90.0), elevation_deg: Some(-30.0), tx_power_dbm: 5.0, antenna_gain_dbi: 3.0, antenna_profile: None, band: "5g".into(), channel: Some(36), htmode: None, country: None, allowed_channels: vec![] },
        ];
        let sim = simulate("1", "5g", 1.0, &[fp.clone()], &profs, &mats, &aps, -67.0).unwrap();
        assert_eq!(sim.method, "fdtd_2d");
        assert!(sim.solver_iterations > 0);
        assert!(sim.blind_cells > 0, "concrete wall should create a shadow with low tx power");
        let plan = plan_channels_and_power(&[fp], &profs, &mats, &aps, 1.0, -67.0).unwrap();
        assert!(plan.requires_approval);
        assert!(plan.summary.blind_cells_after <= plan.summary.blind_cells_before);
    }
}
