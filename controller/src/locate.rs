//! Client localization from 802.11k beacon reports.
//!
//! Clients report beacons they hear (RCPI per neighbor BSS, beacon-table
//! measurement — no off-channel tuning). The controller maps each reported
//! BSSID to its floorplan placement and EIRP and laterates the client
//! position with an indoor path-loss model (n=3.0 exponent).
//!
//! RCPI → dBm per IEEE 802.11: Level(dBm) = RCPI/2 − 110
//! (802.11-2020 §9.4.2.37/Table 9-176); beacon reports per §11.10.9.1 and
//! Measurement Report field §9.4.2.21.7.

use crate::{StateKey, StateStore};
use serde::Serialize;
use std::collections::HashMap;

/// Indoor path-loss exponent (office). Deliberately conservative: the
/// certainty radius communicates the coarse nature of RSSI lateration.
const PATH_LOSS_EXPONENT: f64 = 3.0;

/// Path loss at the 1 m reference distance (dB). The log-distance model is
/// PL(d) = PL(1m) + 10·n·log10(d); PL(1m) ≈ FSPL at 1 m (~40 dB at 2.4 GHz,
/// ~47 dB at 5 GHz); the 2.4 GHz value keeps 5 GHz estimates conservative
/// only in the certainty radius, never in the ranking of anchors.
const PL_1M_DB: f64 = 40.0;

/// Log-normal shadowing spread used for coarse RSSI range uncertainty (dB).
const SHADOWING_DB: f64 = 6.0;
const MIN_RANGE_M: f64 = 0.5;
const MAX_RANGE_M: f64 = 150.0;
const MAX_FIX_RADIUS_M: f64 = 40.0;
const MIN_FIX_RADIUS_M: f64 = 2.0;
const RCPI_MAX: u32 = 220;
const RCPI_PER_DBM: f64 = 2.0;
const RCPI_DBM_OFFSET: f64 = 110.0;
const OBS_TTL_MS: u64 = 600_000;
const OBS_STORE_TTL_MS: u64 = 700_000;
/// Fallback range sigma when the measurement reports no error bound.
const RANGE_UNKNOWN_SIGMA_M: f64 = 3.0;
const RANGE_MIN_SIGMA_M: f64 = 0.5;
const RANGE_MAX_DISTANCE_M: f64 = 4096.0;
const RANGE_ALLOWED_METHODS: [&str; 2] = ["ftm", "ngp"];
const BEARING_ALLOWED_METHODS: [&str; 2] = ["csi", "cfr"];
const BEARING_FREQ_MIN_MHZ: f64 = 2_400.0;
const BEARING_FREQ_MAX_MHZ: f64 = 7_125.0;
const BEARING_SIGMA_MIN_DEG: f64 = 5.0;
const BEARING_SIGMA_MAX_DEG: f64 = 90.0;
const SPEED_OF_LIGHT_M_S: f64 = 299_792_458.0;

/// Convert RCPI to dBm (802.11-2020 §9.4.2.37: RCPI/2 - 110, saturated at 220).
#[must_use] pub fn rcpi_to_dbm(rcpi: u32) -> f64 {
    f64::from(rcpi.min(RCPI_MAX)) / RCPI_PER_DBM - RCPI_DBM_OFFSET
}

/// Estimate distance from an RSSI reading with the same log-distance model
/// used by lateration. `pl_1m_db` is the 1 m path loss for the band
/// (~40 dB at 2.4 GHz, ~46 dB at 5 GHz, ~48 dB at 6 GHz).
#[must_use] pub fn rssi_range_m(rssi_dbm: f64, eirp_dbm: f64, pl_1m_db: f64) -> Option<f64> {
    let loss = eirp_dbm - rssi_dbm;
    if !(loss.is_finite() && loss > 0.0) {
        return None;
    }
    Some(
        10f64
            .powf((loss - pl_1m_db) / (10.0 * PATH_LOSS_EXPONENT))
            .clamp(MIN_RANGE_M, MAX_RANGE_M),
    )
}

/// Outer radius covering the ±shadowing range around an RSSI distance
/// estimate, floored at 2 m and capped at 40 m like the lateration fix.
#[must_use] pub fn rssi_outer_radius_m(distance_m: f64) -> f64 {
    let factor = 10f64.powf(SHADOWING_DB / (10.0 * PATH_LOSS_EXPONENT));
    (distance_m * factor).clamp(MIN_FIX_RADIUS_M, MAX_FIX_RADIUS_M)
}

/// One anchor observation: reporter BSS + the client's RCPI for it.
#[derive(Debug, Clone)]
pub struct Observation {
    pub bssid: String,
    pub rcpi: u32,
}

/// One ranging observation: 802.11mc FTM or 802.11az NGP range to a BSS.
/// `distance_m` is the reported range and `error_m` the reported upper bound
/// (0 when the measurement did not provide one). `method` is "ftm" or "ngp".
#[derive(Debug, Clone, PartialEq)]
pub struct RangeObservation {
    pub bssid: String,
    pub distance_m: f64,
    pub error_m: f64,
    pub method: String,
}

/// Normalize a range method name to the wire vocabulary. Empty defaults to
/// 802.11mc FTM for older/plain agents; unknown methods are rejected.
#[must_use] pub fn normalize_range_method(method: &str) -> Option<String> {
    let m = method.trim().to_ascii_lowercase();
    if m.is_empty() || m == "ftm" || m == "11mc" || m == "802.11mc" {
        return Some("ftm".into());
    }
    if m == "ngp" || m == "11az" || m == "802.11az" {
        return Some("ngp".into());
    }
    if RANGE_ALLOWED_METHODS.contains(&m.as_str()) {
        return Some(m);
    }
    None
}

/// One vector bearing observation from an AP's CSI/CFR capture.
/// `phase_deg` is the raw cross-chain phase difference at the channel centre
/// (chain 1 relative to chain 0), `sigma_deg` its angular uncertainty and
/// `frequency_mhz` the channel centre frequency. The controller applies the
/// per-AP/per-band calibration from fleet config to convert phase to a
/// geometric bearing likelihood (docs/spec/csi-cfr-bearing.md).
#[derive(Debug, Clone, PartialEq)]
pub struct BearingObservation {
    pub bssid: String,
    pub phase_deg: f64,
    pub sigma_deg: f64,
    pub frequency_mhz: f64,
    pub method: String,
}

/// Normalize a bearing source name to the wire vocabulary.
#[must_use] pub fn normalize_bearing_method(method: &str) -> Option<String> {
    let m = method.trim().to_ascii_lowercase();
    if m.is_empty() || m == "csi" || m == "mt76" {
        return Some("csi".into());
    }
    if m == "cfr" || m == "ath12k" {
        return Some("cfr".into());
    }
    if BEARING_ALLOWED_METHODS.contains(&m.as_str()) {
        return Some(m);
    }
    None
}

/// Wrap an angle in degrees into (-180, 180].
#[must_use] pub fn wrap_angle_deg(angle: f64) -> f64 {
    let mut a = angle % 360.0;
    if a > 180.0 {
        a -= 360.0;
    } else if a <= -180.0 {
        a += 360.0;
    }
    a
}

/// Wrap an angle in radians into (-pi, pi].
fn wrap_angle_rad(angle: f64) -> f64 {
    let two_pi = 2.0 * std::f64::consts::PI;
    let mut a = angle % two_pi;
    if a > std::f64::consts::PI {
        a -= two_pi;
    } else if a <= -std::f64::consts::PI {
        a += two_pi;
    }
    a
}

fn band_for_frequency_mhz(freq_mhz: f64) -> &'static str {
    if freq_mhz < 3_000.0 {
        "2g"
    } else if freq_mhz < 5_925.0 {
        "5g"
    } else {
        "6g"
    }
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Fix {
    pub floor: String,
    pub x: f64,
    pub y: f64,
    /// 1-sigma-ish certainty radius (m).
    pub radius_m: f64,
    /// Anchors used, strongest last.
    pub anchors: Vec<String>,
    /// Wall-aware uncertainty region on the floorplan, as closed polygons
    /// (outer boundaries and holes). Empty for legacy circle-only fixes.
    #[serde(default)]
    pub region: Vec<Vec<[f64; 2]>>,
    /// True when the fix/region used wall attenuation from the floorplan.
    #[serde(default)]
    pub wall_aware: bool,
}

/// An anchor BSS: position + EIRP (dBm).
#[derive(Debug, Clone, Copy)]
pub struct Anchor {
    pub floor: &'static str,
    pub x: f64,
    pub y: f64,
    pub eirp_dbm: f64,
}

/// Laterate from observations. `anchors` maps BSSID (lowercase) to
/// (floor, x, y, `eirp_dbm`). Needs >= 2 anchors for a fix; the radius
/// reflects residual fit (>= 3) or a distance-based heuristic (2).
#[must_use] pub fn laterate(
    obs: &[Observation],
    anchors: &HashMap<String, (String, f64, f64, f64), impl std::hash::BuildHasher>,
) -> Option<Fix> {
    let mut pts: Vec<(f64, f64, f64, String)> = Vec::new(); // x, y, dist, bssid
    let mut floors: HashMap<&str, f64> = HashMap::new(); // floor -> weight
    for obs_item in obs {
        let Some((floor, ax, ay, eirp)) = anchors.get(&obs_item.bssid.to_ascii_lowercase()) else {
            continue;
        };
        if obs_item.rcpi == 0 {
            continue;
        }
        let rx_dbm = rcpi_to_dbm(obs_item.rcpi);
        let loss = eirp - rx_dbm; // total path loss dB
        if loss <= 0.0 {
            continue;
        }
        let dist = 10f64.powf((loss - PL_1M_DB) / (10.0 * PATH_LOSS_EXPONENT))
            .clamp(MIN_RANGE_M, MAX_RANGE_M);
        *floors.entry(floor.as_str()).or_default() += 1.0 / (dist * dist);
        pts.push((*ax, *ay, dist, obs_item.bssid.clone()));
    }
    if pts.len() < 2 {
        return None;
    }
    // Linearized lateration: subtract the reference (strongest) circle
    // equation from the others → linear system A·p = b, least squares.
    pts.sort_by(|left, rhs| left.2.partial_cmp(&rhs.2).unwrap_or(std::cmp::Ordering::Equal));
    let (rx0, ry0, d0, _) = pts[0];
    let (mut a11, mut a12, mut a22) = (0.0, 0.0, 0.0);
    let (mut b1, mut b2) = (0.0, 0.0);
    for point in pts.iter().skip(1) {
        // p² - r² = 2(p-r)·x + |r|²... standard difference form:
        // 2(xr-xi)·x + 2(yr-yi)·y = dr² - di² + |p_i|² - |p_r|²
        let ax = 2.0 * (rx0 - point.0);
        let ay = 2.0 * (ry0 - point.1);
        let rhs = d0 * d0 - point.2 * point.2
            + (point.0 * point.0 + point.1 * point.1)
            - (rx0 * rx0 + ry0 * ry0);
        let weight = 1.0 / (point.2 * point.2);
        a11 += ax * ax * weight;
        a12 += ax * ay * weight;
        a22 += ay * ay * weight;
        b1 += ax * rhs * weight;
        b2 += ay * rhs * weight;
    }
    let det = a11 * a22 - a12 * a12;
    let (mut x_coord, mut y_coord) = if det.abs() > 1e-9 {
        ((a22 * b1 - a12 * b2) / det, (a11 * b2 - a12 * b1) / det)
    } else {
        // Degenerate (collinear anchors): weighted centroid fallback.
        let wsum: f64 = pts.iter().map(|point| 1.0 / (point.2 * point.2)).sum();
        (
            pts.iter().map(|point| point.0 / (point.2 * point.2)).sum::<f64>() / wsum,
            pts.iter().map(|point| point.1 / (point.2 * point.2)).sum::<f64>() / wsum,
        )
    };
    // Gauss-Newton refinement on the range residuals.
    for _ in 0..8 {
        let (mut gx, mut gy) = (0.0, 0.0);
        let (mut aa, mut ab, mut bb) = (0.0, 0.0, 0.0);
        for point in &pts {
            let dx = x_coord - point.0;
            let dy = y_coord - point.1;
            let dist = (dx * dx + dy * dy).sqrt().max(1e-3);
            let weight = 1.0 / (point.2 * point.2);
            let jx = dx / dist;
            let jy = dy / dist;
            aa += jx * jx * weight;
            ab += jx * jy * weight;
            bb += jy * jy * weight;
            let residual = dist - point.2;
            gx += jx * weight * residual;
            gy += jy * weight * residual;
        }
        let det = aa * bb - ab * ab;
        if det.abs() < 1e-12 {
            break;
        }
        x_coord -= (bb * gx - ab * gy) / det;
        y_coord -= (aa * gy - ab * gx) / det;
    }
    // Residual RMS → base certainty radius; with 2 anchors the solution is
    // weakly constrained along the connector axis, so widen it.
    let rms = (pts
        .iter()
        .map(|point| {
            let dist = ((x_coord - point.0).powi(2) + (y_coord - point.1).powi(2)).sqrt();
            (dist - point.2).powi(2)
        })
        .sum::<f64>()
        / pts.len() as f64)
        .sqrt();
    let mut radius = if pts.len() == 2 { 6.0 } else { 2.5 } + 2.0 * rms;

    // Geometry/GDOP term: range uncertainty grows with distance under
    // log-normal shadowing, and poor anchor geometry (e.g. co-located APs)
    // makes the position covariance large even when residuals look small.
    // Use the major axis of the 1-sigma position covariance as a lower bound
    // on the certainty radius so clustered anchors honestly widen the ring.
    let rel_sigma = std::f64::consts::LN_10 / 10.0 * SHADOWING_DB / PATH_LOSS_EXPONENT;
    let (mut hxx, mut hxy, mut hyy) = (0.0_f64, 0.0_f64, 0.0_f64);
    for point in &pts {
        let dx = x_coord - point.0;
        let dy = y_coord - point.1;
        let dist = (dx * dx + dy * dy).sqrt().max(1e-3);
        let sigma = (point.2 * rel_sigma).max(1.0);
        let weight = 1.0 / (sigma * sigma);
        let jx = dx / dist;
        let jy = dy / dist;
        hxx += jx * jx * weight;
        hxy += jx * jy * weight;
        hyy += jy * jy * weight;
    }
    let det = hxx * hyy - hxy * hxy;
    let geom_sigma = if det.abs() < 1e-12 {
        40.0
    } else {
        let cxx = hyy / det;
        let cyy = hxx / det;
        let cxy = -hxy / det;
        let tr = cxx + cyy;
        let disc = ((cxx - cyy) * 0.5).powi(2) + cxy * cxy;
        (tr * 0.5 + disc.sqrt()).max(0.0).sqrt()
    };
    radius = radius.max(geom_sigma);
    if !radius.is_finite() {
        radius = 15.0;
    }
    // Floor: weight by 1/d^2 of the strongest anchors on each floor.
    let floor = floors
        .iter()
        .max_by(|left, rhs| left.1.partial_cmp(rhs.1).unwrap_or(std::cmp::Ordering::Equal))
        .map(|(floor_name, _)| (*floor_name).to_string())
        .unwrap_or_default();
    pts.sort_by(|left, rhs| left.2.partial_cmp(&rhs.2).unwrap_or(std::cmp::Ordering::Equal));
    Some(Fix {
        floor,
        x: x_coord,
        y: y_coord,
        radius_m: radius.min(40.0),
        anchors: pts.into_iter().map(|point| point.3).collect(),
        region: Vec::new(),
        wall_aware: false,
    })
}

/// Wall-aware grid localization over the floorplan.
///
/// For each candidate grid cell on a floor, predict RSSI from every observed
/// anchor using free-space path loss plus wall attenuation along the straight
/// AP→cell segment. The likelihood is compared with the measured RCPI and,
/// when available, with 802.11mc FTM / 802.11az NGP range observations. Both
/// measurement types are fused in the same chi-square grid; ranging is never
/// used only as a fallback for missing RRM reports and RRM is never used only
/// as a fallback for missing ranges.
///
/// RCPI conversion: 802.11-2020 §9.4.2.37/Table 9-176 (Level(dBm) = RCPI/2 −
/// 110); beacon reports §11.10.9.1 and §9.4.2.21.7; FTM range reports
/// §11.10.9.11 and §9.4.2.21.18.
pub fn localize(store: &StateStore, obs: &[Observation], at: u64) -> Option<Fix> {
    localize_with_ranges(store, obs, &[], at)
}

/// Fused RRM + ranging localization. `obs` are 802.11k beacon-report RCPI
/// observations; `ranges` are 802.11mc/802.11az ranges. Either source may be
/// empty, but when both are present every term contributes to the same
/// likelihood.
pub fn localize_with_ranges(
    store: &StateStore,
    obs: &[Observation],
    ranges: &[RangeObservation],
    at: u64,
) -> Option<Fix> {
    localize_with_bearings(store, obs, ranges, &[], at)
}

/// Fused RRM + ranging + CSI/CFR bearing localization. Every available
/// observation source contributes to the same wall-aware grid likelihood.
pub fn localize_with_bearings(
    store: &StateStore,
    obs: &[Observation],
    ranges: &[RangeObservation],
    bearings: &[BearingObservation],
    at: u64,
) -> Option<Fix> {
    if obs.is_empty() && ranges.is_empty() && bearings.is_empty() {
        return None;
    }
    let anchors = anchor_table(store, at);
    if anchors.is_empty() {
        return None;
    }
    let floors = crate::rf::load_floorplans(store, at);
    if floors.is_empty() {
        return None;
    }
    let profiles = crate::rf::load_wall_profiles(store, at);
    let materials = crate::rf::load_materials(store, at);
    let mut freq_by_bssid: HashMap<String, f64> = HashMap::new();
    for (_ap, bsses) in crate::neighbor::all_ap_bss(store, at) {
        for b in bsses {
            if let Some(freq) = crate::rf::band_frequency_hz(crate::neighbor::op_class_band(b.op_class)) {
                freq_by_bssid.insert(b.bssid.to_ascii_lowercase(), freq);
            }
        }
    }
    struct Measured<'a> {
        bssid: &'a str,
        floor: &'a str,
        ax: f64,
        ay: f64,
        eirp: f64,
        freq_hz: f64,
        rssi_dbm: f64,
    }
    struct RangeMeasured<'a> {
        bssid: &'a str,
        floor: &'a str,
        ax: f64,
        ay: f64,
        distance_m: f64,
        sigma_m: f64,
    }
    struct BearingMeasured<'a> {
        bssid: &'a str,
        floor: &'a str,
        ax: f64,
        ay: f64,
        broadside_rad: f64,
        phase_scale: f64,
        measured_phase_rad: f64,
        sigma_rad: f64,
    }
    let mut measured = Vec::new();
    for o in obs {
        if o.rcpi == 0 {
            continue;
        }
        let key = o.bssid.to_ascii_lowercase();
        let Some((floor, ax, ay, eirp)) = anchors.get(&key) else { continue };
        let freq_hz = freq_by_bssid
            .get(&key)
            .copied()
            .unwrap_or(5_500_000_000.0);
        measured.push(Measured {
            bssid: &o.bssid,
            floor: floor.as_str(),
            ax: *ax,
            ay: *ay,
            eirp: *eirp,
            freq_hz,
            rssi_dbm: rcpi_to_dbm(o.rcpi),
        });
    }
    let mut range_measured = Vec::new();
    for r in ranges {
        if !r.distance_m.is_finite()
            || r.distance_m <= 0.0
            || r.distance_m > RANGE_MAX_DISTANCE_M
        {
            continue;
        }
        let key = r.bssid.to_ascii_lowercase();
        let Some((floor, ax, ay, _eirp)) = anchors.get(&key) else { continue };
        let sigma_m = if r.error_m.is_finite() && r.error_m > 0.0 {
            r.error_m.max(RANGE_MIN_SIGMA_M)
        } else {
            RANGE_UNKNOWN_SIGMA_M
        };
        range_measured.push(RangeMeasured {
            bssid: &r.bssid,
            floor: floor.as_str(),
            ax: *ax,
            ay: *ay,
            distance_m: r.distance_m,
            sigma_m,
        });
    }
    let bearing_anchors = bearing_anchor_table(store, at);
    let mut bearing_measured = Vec::new();
    for b in bearings {
        if !b.phase_deg.is_finite()
            || !b.sigma_deg.is_finite()
            || !b.frequency_mhz.is_finite()
            || !(BEARING_FREQ_MIN_MHZ..=BEARING_FREQ_MAX_MHZ).contains(&b.frequency_mhz)
            || normalize_bearing_method(&b.method).is_none()
        {
            continue;
        }
        let key = b.bssid.to_ascii_lowercase();
        let Some(anchor) = bearing_anchors.get(&key) else { continue };
        let band = band_for_frequency_mhz(b.frequency_mhz);
        let Some(cal) = anchor.calibrations.get(band) else { continue };
        let spacing_m = cal.antenna_spacing_mm / 1000.0;
        if !(spacing_m.is_finite() && spacing_m > 0.0) {
            continue;
        }
        let broadside_rad = (anchor.azimuth_deg + cal.bearing_offset_deg).to_radians();
        let phase_scale = 2.0 * std::f64::consts::PI * spacing_m
            * (b.frequency_mhz * 1e6)
            / SPEED_OF_LIGHT_M_S;
        let measured_phase_rad = wrap_angle_deg(b.phase_deg - cal.phase_offset_deg).to_radians();
        let sigma_deg = b.sigma_deg.clamp(BEARING_SIGMA_MIN_DEG, BEARING_SIGMA_MAX_DEG);
        bearing_measured.push(BearingMeasured {
            bssid: &b.bssid,
            floor: anchor.floor.as_str(),
            ax: anchor.x,
            ay: anchor.y,
            broadside_rad,
            phase_scale,
            measured_phase_rad,
            sigma_rad: sigma_deg.to_radians(),
        });
    }
    if measured.is_empty() && range_measured.is_empty() && bearing_measured.is_empty() {
        return None;
    }

    const STEP_M: f64 = 0.5;
    const SIGMA_DB: f64 = SHADOWING_DB;
    const DELTA_CHI2: f64 = 2.30; // ~1 sigma, 2D position (68%)
    let pl_1m = |freq_hz: f64| 20.0 * (freq_hz / 1e6).log10() - 27.55;

    struct Grid {
        fp_index: usize,
        cols: usize,
        rows: usize,
        chi2: Vec<f64>,
        best: f64,
    }
    let mut best_grid: Option<Grid> = None;
    for (fi, fp) in floors.iter().enumerate() {
        let on_floor_rssi: Vec<&Measured> = measured.iter().filter(|m| m.floor == fp.floor).collect();
        let on_floor_range: Vec<&RangeMeasured> =
            range_measured.iter().filter(|m| m.floor == fp.floor).collect();
        let on_floor_bearing: Vec<&BearingMeasured> =
            bearing_measured.iter().filter(|m| m.floor == fp.floor).collect();
        if on_floor_rssi.is_empty() && on_floor_range.is_empty() && on_floor_bearing.is_empty() {
            continue;
        }
        let cols = (fp.width_m / STEP_M).ceil().max(1.0) as usize;
        let rows = (fp.height_m / STEP_M).ceil().max(1.0) as usize;
        let mut chi2 = vec![0.0_f64; cols * rows];
        let mut best = f64::INFINITY;
        for r in 0..rows {
            let y = (r as f64 + 0.5) * STEP_M;
            for c in 0..cols {
                let x = (c as f64 + 0.5) * STEP_M;
                let mut sum = 0.0_f64;
                for m in &on_floor_rssi {
                    let d = ((x - m.ax).powi(2) + (y - m.ay).powi(2)).sqrt().max(0.25);
                    let wall_db = crate::rf::path_wall_loss_db(
                        fp,
                        &profiles,
                        &materials,
                        crate::rf::Point2 { x: m.ax, y: m.ay },
                        crate::rf::Point2 { x, y },
                        m.freq_hz,
                    );
                    let predicted = m.eirp - (pl_1m(m.freq_hz) + 10.0 * PATH_LOSS_EXPONENT * d.log10()) - wall_db;
                    let diff = (predicted - m.rssi_dbm) / SIGMA_DB;
                    sum += diff * diff;
                }
                for m in &on_floor_range {
                    let d = ((x - m.ax).powi(2) + (y - m.ay).powi(2)).sqrt().max(0.25);
                    let diff = (d - m.distance_m) / m.sigma_m;
                    sum += diff * diff;
                }
                for m in &on_floor_bearing {
                    // 0 = north (-y), clockwise positive, matching the AP
                    // placement azimuth convention. A two-chain linear array
                    // measures sin(phi - broadside), which is inherently
                    // symmetric about the array axis (two rays in 2D, a cone
                    // in 3D); wrapping the phase residual preserves that
                    // (docs/spec/csi-cfr-bearing.md).
                    let phi = (x - m.ax).atan2(-(y - m.ay));
                    let predicted = m.phase_scale * (phi - m.broadside_rad).sin();
                    let residual = wrap_angle_rad(predicted - m.measured_phase_rad);
                    let diff = residual / m.sigma_rad;
                    sum += diff * diff;
                }
                let idx = r * cols + c;
                chi2[idx] = sum;
                if sum < best {
                    best = sum;
                }
            }
        }
        let replace = best_grid.as_ref().is_none_or(|g| best < g.best);
        if replace {
            best_grid = Some(Grid { fp_index: fi, cols, rows, chi2, best });
        }
    }
    let grid = best_grid?;
    let fp = &floors[grid.fp_index];
    let threshold = grid.best + DELTA_CHI2;
    let mut mask = vec![false; grid.cols * grid.rows];
    let mut weight_sum = 0.0_f64;
    let mut wx = 0.0_f64;
    let mut wy = 0.0_f64;
    for r in 0..grid.rows {
        let y = (r as f64 + 0.5) * STEP_M;
        for c in 0..grid.cols {
            let idx = r * grid.cols + c;
            if grid.chi2[idx] <= threshold {
                mask[idx] = true;
                let x = (c as f64 + 0.5) * STEP_M;
                let w = (-0.5 * (grid.chi2[idx] - grid.best)).exp();
                weight_sum += w;
                wx += x * w;
                wy += y * w;
            }
        }
    }
    if weight_sum <= 0.0 {
        return None;
    }
    let x = wx / weight_sum;
    let y = wy / weight_sum;
    // Trace boundary loops of the filled-cell mask (integer grid corners).
    let mut edges: HashMap<(usize, usize), Vec<(usize, usize)>> = HashMap::new();
    let filled = |c: isize, r: isize| -> bool {
        if c < 0 || r < 0 || c >= grid.cols as isize || r >= grid.rows as isize {
            return false;
        }
        mask[r as usize * grid.cols + c as usize]
    };
    for r in 0..grid.rows {
        for c in 0..grid.cols {
            if !mask[r * grid.cols + c] {
                continue;
            }
            let (ci, ri) = (c as isize, r as isize);
            let mut add = |a: (usize, usize), b: (usize, usize)| {
                edges.entry(a).or_default().push(b);
            };
            if !filled(ci, ri - 1) { add((c, r), (c + 1, r)); }
            if !filled(ci + 1, ri) { add((c + 1, r), (c + 1, r + 1)); }
            if !filled(ci, ri + 1) { add((c + 1, r + 1), (c, r + 1)); }
            if !filled(ci - 1, ri) { add((c, r + 1), (c, r)); }
        }
    }
    let mut region: Vec<Vec<[f64; 2]>> = Vec::new();
    let mut max_r = 0.0_f64;
    while let Some((&start, _)) = edges.iter().find(|(_, v)| !v.is_empty()) {
        let mut loop_pts: Vec<(usize, usize)> = Vec::new();
        let mut cur = start;
        for _ in 0..100_000 {
            loop_pts.push(cur);
            let Some(nexts) = edges.get_mut(&cur) else { break };
            let Some(next) = nexts.pop() else { break };
            if next == start {
                break;
            }
            cur = next;
        }
        if loop_pts.len() < 3 {
            continue;
        }
        // Drop collinear interior points to keep the payload small.
        let mut simplified: Vec<[f64; 2]> = Vec::new();
        let n = loop_pts.len();
        for i in 0..n {
            let prev = loop_pts[(i + n - 1) % n];
            let curp = loop_pts[i];
            let next = loop_pts[(i + 1) % n];
            let cross = (curp.0 as isize - prev.0 as isize) * (next.1 as isize - curp.1 as isize)
                - (curp.1 as isize - prev.1 as isize) * (next.0 as isize - curp.0 as isize);
            if cross != 0 {
                simplified.push([curp.0 as f64 * STEP_M, curp.1 as f64 * STEP_M]);
            }
        }
        if simplified.len() >= 3 {
            for p in &simplified {
                let d = ((p[0] - x).powi(2) + (p[1] - y).powi(2)).sqrt();
                if d > max_r {
                    max_r = d;
                }
            }
            region.push(simplified);
        }
    }
    let mut anchors_used: Vec<String> = measured
        .iter()
        .map(|m| m.bssid.to_string())
        .chain(range_measured.iter().map(|m| m.bssid.to_string()))
        .chain(bearing_measured.iter().map(|m| m.bssid.to_string()))
        .collect();
    anchors_used.sort();
    anchors_used.dedup();
    Some(Fix {
        floor: fp.floor.clone(),
        x,
        y,
        radius_m: max_r.clamp(1.0, 40.0),
        anchors: anchors_used,
        region,
        wall_aware: true,
    })
}

/// Record one beacon observation batch for a client. `at_ms` now; entries
/// live 10 minutes (stale anchors poison a fix).
pub fn record_observations(store: &StateStore, client: &str, obs: &[Observation]) {
    if obs.is_empty() {
        return;
    }
    let key = StateKey::UserField { client: client.to_string(), field: "beacon_obs".into() };
    let now = crate::now_ms();
    let mut map = store
        .get(&key, now)
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_default();
    for o in obs {
        map.insert(
            o.bssid.to_ascii_lowercase(),
            serde_json::json!({"rcpi": o.rcpi, "at_ms": now}),
        );
    }
    // Prune entries older than 10 minutes.
    let cutoff = now.saturating_sub(OBS_TTL_MS);
    map.retain(|_, v| v.get("at_ms").and_then(serde_json::Value::as_u64).unwrap_or(0) >= cutoff);
    let ttl = Some(now + OBS_STORE_TTL_MS);
    store.set_local(key, serde_json::Value::Object(map), ttl);
}

/// The stored, unexpired observations of a client.
pub fn client_observations(store: &StateStore, client: &str, at: u64) -> Vec<Observation> {
    let Some(v) = store.get(
        &StateKey::UserField { client: client.to_string(), field: "beacon_obs".into() },
        at,
    ) else {
        return Vec::new();
    };
    let Some(obj) = v.as_object() else { return Vec::new() };
    let cutoff = at.saturating_sub(OBS_TTL_MS);
    obj.iter()
        .filter_map(|(bssid, e)| {
            let at_ms = e.get("at_ms").and_then(serde_json::Value::as_u64)?;
            if at_ms < cutoff {
                return None;
            }
            Some(Observation {
                bssid: bssid.clone(),
                rcpi: e.get("rcpi").and_then(serde_json::Value::as_u64).unwrap_or(0) as u32,
            })
        })
        .collect()
}

/// Record one ranging observation batch for a client. `at_ms` now; entries
/// live 10 minutes, matching beacon observations so stale ranges cannot
/// dominate a later fix.
pub fn record_range_observations(store: &StateStore, client: &str, obs: &[RangeObservation]) {
    if obs.is_empty() {
        return;
    }
    let now = crate::now_ms();
    let key = StateKey::UserField { client: client.to_string(), field: "range_obs".into() };
    let mut map = store
        .get(&key, now)
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_default();
    for o in obs {
        if !o.distance_m.is_finite()
            || o.distance_m <= 0.0
            || o.distance_m > RANGE_MAX_DISTANCE_M
            || !o.error_m.is_finite()
            || o.error_m < 0.0
        {
            continue;
        }
        let Some(method) = normalize_range_method(&o.method) else { continue };
        map.insert(
            o.bssid.to_ascii_lowercase(),
            serde_json::json!({
                "distance_m": o.distance_m,
                "error_m": o.error_m,
                "method": method,
                "at_ms": now,
            }),
        );
    }
    let cutoff = now.saturating_sub(OBS_TTL_MS);
    map.retain(|_, v| v.get("at_ms").and_then(serde_json::Value::as_u64).unwrap_or(0) >= cutoff);
    let ttl = Some(now + OBS_STORE_TTL_MS);
    store.set_local(key, serde_json::Value::Object(map), ttl);
}

/// The stored, unexpired ranging observations of a client.
pub fn client_range_observations(store: &StateStore, client: &str, at: u64) -> Vec<RangeObservation> {
    let Some(v) = store.get(
        &StateKey::UserField { client: client.to_string(), field: "range_obs".into() },
        at,
    ) else {
        return Vec::new();
    };
    let Some(obj) = v.as_object() else { return Vec::new() };
    let cutoff = at.saturating_sub(OBS_TTL_MS);
    obj.iter()
        .filter_map(|(bssid, e)| {
            let at_ms = e.get("at_ms").and_then(serde_json::Value::as_u64)?;
            if at_ms < cutoff {
                return None;
            }
            let distance_m = e.get("distance_m").and_then(serde_json::Value::as_f64)?;
            let error_m = e.get("error_m").and_then(serde_json::Value::as_f64).unwrap_or(0.0);
            let method = normalize_range_method(
                e.get("method").and_then(serde_json::Value::as_str).unwrap_or("ftm"),
            )?;
            if !distance_m.is_finite()
                || distance_m <= 0.0
                || distance_m > RANGE_MAX_DISTANCE_M
                || !error_m.is_finite()
                || error_m < 0.0
            {
                return None;
            }
            Some(RangeObservation {
                bssid: bssid.clone(),
                distance_m,
                error_m,
                method,
            })
        })
        .collect()
}

/// Record one bearing observation batch for a client. Entries live 10
/// minutes, matching beacon and range observations. Multiple captures for
/// one BSSID are kept as a batch and aggregated into a tighter estimate.
pub fn record_bearing_observations(store: &StateStore, client: &str, obs: &[BearingObservation]) {
    if obs.is_empty() {
        return;
    }
    let now = crate::now_ms();
    let key = StateKey::UserField { client: client.to_string(), field: "bearing_obs".into() };
    let mut map = store
        .get(&key, now)
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_default();
    let mut batches: HashMap<String, Vec<serde_json::Value>> = HashMap::new();
    for o in obs {
        if !o.phase_deg.is_finite()
            || !o.sigma_deg.is_finite()
            || !o.frequency_mhz.is_finite()
            || !(BEARING_FREQ_MIN_MHZ..=BEARING_FREQ_MAX_MHZ).contains(&o.frequency_mhz)
        {
            continue;
        }
        let Some(method) = normalize_bearing_method(&o.method) else { continue };
        batches
            .entry(o.bssid.to_ascii_lowercase())
            .or_default()
            .push(serde_json::json!({
                "phase_deg": wrap_angle_deg(o.phase_deg),
                "sigma_deg": o.sigma_deg,
                "frequency_mhz": o.frequency_mhz,
                "method": method,
                "at_ms": now,
            }));
    }
    for (bssid, list) in batches {
        map.insert(bssid, serde_json::json!({"at_ms": now, "obs": list}));
    }
    let cutoff = now.saturating_sub(OBS_TTL_MS);
    map.retain(|_, v| v.get("at_ms").and_then(serde_json::Value::as_u64).unwrap_or(0) >= cutoff);
    let ttl = Some(now + OBS_STORE_TTL_MS);
    store.set_local(key, serde_json::Value::Object(map), ttl);
}

fn parse_bearing_entry(bssid: &str, e: &serde_json::Value) -> Option<BearingObservation> {
    let phase_deg = e.get("phase_deg").and_then(serde_json::Value::as_f64)?;
    let sigma_deg = e.get("sigma_deg").and_then(serde_json::Value::as_f64)?;
    let frequency_mhz = e.get("frequency_mhz").and_then(serde_json::Value::as_f64)?;
    let method = normalize_bearing_method(
        e.get("method").and_then(serde_json::Value::as_str).unwrap_or(""),
    )?;
    if !phase_deg.is_finite()
        || !sigma_deg.is_finite()
        || !frequency_mhz.is_finite()
        || !(BEARING_FREQ_MIN_MHZ..=BEARING_FREQ_MAX_MHZ).contains(&frequency_mhz)
    {
        return None;
    }
    Some(BearingObservation {
        bssid: bssid.to_string(),
        phase_deg,
        sigma_deg,
        frequency_mhz,
        method,
    })
}

/// The stored, unexpired bearing observations of a client.
pub fn client_bearing_observations(store: &StateStore, client: &str, at: u64) -> Vec<BearingObservation> {
    let Some(v) = store.get(
        &StateKey::UserField { client: client.to_string(), field: "bearing_obs".into() },
        at,
    ) else {
        return Vec::new();
    };
    let Some(obj) = v.as_object() else { return Vec::new() };
    let cutoff = at.saturating_sub(OBS_TTL_MS);
    let mut out = Vec::new();
    for (bssid, e) in obj {
        let Some(at_ms) = e.get("at_ms").and_then(serde_json::Value::as_u64) else { continue };
        if at_ms < cutoff {
            continue;
        }
        if let Some(arr) = e.get("obs").and_then(serde_json::Value::as_array) {
            for item in arr {
                if let Some(obs) = parse_bearing_entry(bssid, item) {
                    out.push(obs);
                }
            }
        } else if let Some(obs) = parse_bearing_entry(bssid, e) {
            out.push(obs);
        }
    }
    out
}

/// Aggregate a per-BSSID capture batch into one weighted circular phase and
/// tighter uncertainty. Mirror/grating lobes remain in the controller model.
fn aggregate_bearing_observations(group: &[BearingObservation]) -> Option<(f64, f64, f64, String)> {
    let first = group.first()?;
    if group.len() == 1 {
        return Some((first.phase_deg, first.sigma_deg, first.frequency_mhz, first.method.clone()));
    }
    let mut sum_sin = 0.0;
    let mut sum_cos = 0.0;
    let mut sum_w = 0.0;
    for b in group {
        let sigma = b.sigma_deg.clamp(BEARING_SIGMA_MIN_DEG, BEARING_SIGMA_MAX_DEG).to_radians();
        let w = 1.0 / (sigma * sigma);
        let ph = b.phase_deg.to_radians();
        sum_sin += w * ph.sin();
        sum_cos += w * ph.cos();
        sum_w += w;
    }
    if !(sum_w.is_finite() && sum_w > 0.0) {
        return None;
    }
    let r = (sum_sin * sum_sin + sum_cos * sum_cos).sqrt() / sum_w;
    let phase_deg = wrap_angle_deg(sum_sin.atan2(sum_cos).to_degrees());
    let base_sigma_deg = (1.0 / sum_w).sqrt().to_degrees();
    let sigma_deg = (base_sigma_deg / r.max(0.1))
        .clamp(BEARING_SIGMA_MIN_DEG, BEARING_SIGMA_MAX_DEG);
    Some((phase_deg, sigma_deg, first.frequency_mhz, first.method.clone()))
}

/// One calibrated bearing vector for visualization (rays in world degrees,
/// 0 = north, clockwise positive). Two-chain arrays have mirror/grating
/// lobes; each local minimum of the phase likelihood is listed.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct BearingVector {
    pub bssid: String,
    pub floor: String,
    pub x: f64,
    pub y: f64,
    pub rays_deg: Vec<f64>,
    pub sigma_deg: f64,
    pub method: String,
}

/// Calibrated bearing vectors for a client's stored observations, used by
/// the UI to draw the AP-to-client ray likelihoods on the floorplan.
pub fn client_bearing_vectors(store: &StateStore, client: &str, at: u64) -> Vec<BearingVector> {
    let obs = client_bearing_observations(store, client, at);
    if obs.is_empty() {
        return Vec::new();
    }
    let mut groups: HashMap<String, Vec<BearingObservation>> = HashMap::new();
    for b in obs {
        groups.entry(b.bssid.to_ascii_lowercase()).or_default().push(b);
    }
    let anchors = bearing_anchor_table(store, at);
    let mut out = Vec::new();
    for (key, group) in groups {
        let Some((phase_deg, sigma_deg_raw, frequency_mhz, method)) =
            aggregate_bearing_observations(&group)
        else { continue };
        let Some(anchor) = anchors.get(&key) else { continue };
        let band = band_for_frequency_mhz(frequency_mhz);
        let Some(cal) = anchor.calibrations.get(band) else { continue };
        let spacing_m = cal.antenna_spacing_mm / 1000.0;
        if !(spacing_m.is_finite() && spacing_m > 0.0) {
            continue;
        }
        let broadside_rad = (anchor.azimuth_deg + cal.bearing_offset_deg).to_radians();
        let phase_scale = 2.0 * std::f64::consts::PI * spacing_m
            * (frequency_mhz * 1e6)
            / SPEED_OF_LIGHT_M_S;
        let measured = wrap_angle_deg(phase_deg - cal.phase_offset_deg).to_radians();
        let sigma_deg = sigma_deg_raw.clamp(BEARING_SIGMA_MIN_DEG, BEARING_SIGMA_MAX_DEG);
        let sigma_rad = sigma_deg.to_radians();
        let mut scores = [0.0_f64; 360];
        for (deg, score) in scores.iter_mut().enumerate() {
            let phi = (deg as f64).to_radians();
            let predicted = phase_scale * (phi - broadside_rad).sin();
            let residual = wrap_angle_rad(predicted - measured);
            *score = residual.abs() / sigma_rad;
        }
        let mut rays = Vec::new();
        for deg in 0..360usize {
            let prev = scores[(deg + 359) % 360];
            let next = scores[(deg + 1) % 360];
            if scores[deg] <= prev && scores[deg] <= next && scores[deg] <= 1.5 {
                rays.push(deg as f64);
                if rays.len() >= 4 {
                    break;
                }
            }
        }
        if rays.is_empty() {
            if let Some((deg, _)) = scores.iter().enumerate()
                .min_by(|a, b| a.1.partial_cmp(b.1).unwrap_or(std::cmp::Ordering::Equal))
            {
                rays.push(deg as f64);
            }
        }
        out.push(BearingVector {
            bssid: key,
            floor: anchor.floor.clone(),
            x: anchor.x,
            y: anchor.y,
            rays_deg: rays,
            sigma_deg,
            method,
        });
    }
    out.sort_by(|a, b| a.bssid.cmp(&b.bssid));
    out
}

/// One per-AP row for the locate detail table: measured range, both RSSI
/// directions (client-heard AP RCPI and AP-heard client signal) and the
/// calibrated bearing ray solutions (two for a 2x2 array).
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct LocateAnchorRow {
    pub bssid: String,
    pub ap: String,
    pub floor: Option<String>,
    pub range_m: Option<f64>,
    pub range_error_m: Option<f64>,
    pub range_method: Option<String>,
    pub client_rssi_dbm: Option<f64>,
    pub ap_rssi_dbm: Option<f64>,
    pub bearing_rays_deg: Vec<f64>,
    pub bearing_sigma_deg: Option<f64>,
    pub bearing_method: Option<String>,
}

/// Collect the per-AP measurements that contributed to a locate result.
pub fn client_anchor_rows(
    store: &StateStore,
    client: &str,
    at: u64,
    serving_ap: Option<&str>,
    ap_rssi_dbm: Option<f64>,
) -> Vec<LocateAnchorRow> {
    let anchors = anchor_table(store, at);
    let mut bssid_to_ap = HashMap::new();
    let mut bssid_freq_hz = HashMap::new();
    for (ap, bsses) in crate::neighbor::all_ap_bss(store, at) {
        for b in bsses {
            let key = b.bssid.to_ascii_lowercase();
            if let Some(freq) = crate::rf::band_frequency_hz(crate::neighbor::op_class_band(b.op_class)) {
                bssid_freq_hz.insert(key.clone(), freq);
            }
            bssid_to_ap.insert(key, ap.clone());
        }
    }
    let mut rows: HashMap<String, LocateAnchorRow> = HashMap::new();
    let row = |bssid: &str| -> LocateAnchorRow {
        let key = bssid.to_ascii_lowercase();
        let ap = bssid_to_ap.get(&key).cloned().unwrap_or_default();
        let floor = anchors.get(&key).map(|(f, _, _, _)| f.clone());
        LocateAnchorRow {
            bssid: key,
            ap,
            floor,
            range_m: None,
            range_error_m: None,
            range_method: None,
            client_rssi_dbm: None,
            ap_rssi_dbm: None,
            bearing_rays_deg: Vec::new(),
            bearing_sigma_deg: None,
            bearing_method: None,
        }
    };
    for o in client_observations(store, client, at) {
        if o.rcpi == 0 {
            continue;
        }
        let entry = rows.entry(o.bssid.to_ascii_lowercase()).or_insert_with(|| row(&o.bssid));
        entry.client_rssi_dbm = Some(rcpi_to_dbm(o.rcpi));
    }
    for r in client_range_observations(store, client, at) {
        let entry = rows.entry(r.bssid.to_ascii_lowercase()).or_insert_with(|| row(&r.bssid));
        entry.range_m = Some(r.distance_m);
        entry.range_error_m = Some(r.error_m);
        entry.range_method = Some(r.method);
    }
    for v in client_bearing_vectors(store, client, at) {
        let entry = rows.entry(v.bssid.to_ascii_lowercase()).or_insert_with(|| row(&v.bssid));
        entry.bearing_rays_deg = v.rays_deg;
        entry.bearing_sigma_deg = Some(v.sigma_deg);
        entry.bearing_method = Some(v.method);
    }
    // Clients without FTM/11az support still yield an RSSI-derived distance
    // estimate. Prefer the beacon-report RCPI (client-heard AP) and fall back
    // to the serving AP's station signal (AP-heard client); label the source
    // so the UI never presents it as a time-of-flight range.
    for (key, entry) in &mut rows {
        if let Some(rssi) = ap_rssi_dbm {
            if serving_ap.is_some_and(|serving| serving == entry.ap) {
                entry.ap_rssi_dbm = Some(rssi);
            }
        }
        if entry.range_m.is_some() {
            continue;
        }
        let (rssi, method) = match (entry.client_rssi_dbm, entry.ap_rssi_dbm) {
            (Some(v), _) => (v, "rssi"),
            (None, Some(v)) => (v, "rssi-ap"),
            _ => continue,
        };
        let Some((_, _, _, eirp)) = anchors.get(key) else { continue };
        let Some(freq_hz) = bssid_freq_hz.get(key).copied() else { continue };
        let pl_1m = 20.0 * (freq_hz / 1e6).log10() - 27.55;
        if let Some(distance_m) = rssi_range_m(rssi, *eirp, pl_1m) {
            entry.range_m = Some(distance_m);
            entry.range_method = Some(method.into());
        }
    }
    let mut out: Vec<LocateAnchorRow> = rows.into_values().collect();
    out.sort_by(|a, b| a.ap.cmp(&b.ap).then_with(|| a.bssid.cmp(&b.bssid)));
    out
}

#[derive(Debug, Clone)]
struct BearingAnchor {
    floor: String,
    x: f64,
    y: f64,
    azimuth_deg: f64,
    calibrations: HashMap<String, crate::rf::BearingCalibration>,
}

/// BSSID → AP placement + per-band bearing calibration.
fn bearing_anchor_table(store: &StateStore, at: u64) -> HashMap<String, BearingAnchor> {
    let placements = crate::ui::ap_placements_snapshot(store, at);
    let mut out = HashMap::new();
    for (ap, bsses) in crate::neighbor::all_ap_bss(store, at) {
        let Some((floor, p)) = placements.get(&ap) else { continue };
        let fleet = store.get(
            &StateKey::UserField { client: format!("ap:{ap}"), field: "fleet".into() },
            at,
        );
        let Some(cal_json) = fleet
            .as_ref()
            .and_then(|v| v.get("bearing_calibrations"))
        else {
            continue;
        };
        let Ok(calibrations) =
            serde_json::from_value::<HashMap<String, crate::rf::BearingCalibration>>(cal_json.clone())
        else {
            continue;
        };
        if calibrations.is_empty() {
            continue;
        }
        let anchor = BearingAnchor {
            floor: floor.clone(),
            x: p.x,
            y: p.y,
            azimuth_deg: p.azimuth_deg.or(p.facing_deg).unwrap_or(0.0),
            calibrations,
        };
        for b in bsses {
            out.insert(b.bssid.to_ascii_lowercase(), anchor.clone());
        }
    }
    out
}

/// Anchor table for lateration: reporting BSSID → (floor, x, y, EIRP dBm).
/// Positions from floorplan placements / fleet fallback; EIRP from the
/// placement TX power (default 20 dBm) + antenna gain (default 3 dBi).
pub fn anchor_table(
    store: &StateStore,
    at: u64,
) -> HashMap<String, (String, f64, f64, f64)> {
    let mut out = HashMap::new();
    let placements = crate::ui::ap_placements_snapshot(store, at);
    for (ap, bsses) in crate::neighbor::all_ap_bss(store, at) {
        let Some((floor, p)) = placements.get(&ap) else { continue };
        let gain = p.antenna_gain_dbi.unwrap_or_else(|| {
            p.antenna_profile.as_deref()
                .and_then(crate::rf::AntennaProfile::parse)
                .map_or(3.0, super::rf::AntennaProfile::default_gain_dbi)
        });
        let eirp = p.tx_power_dbm.unwrap_or(20.0) + gain;
        for b in bsses {
            out.insert(
                b.bssid.to_ascii_lowercase(),
                (floor.clone(), p.x, p.y, eirp),
            );
        }
    }
    out
}

const DEFAULT_BEARING_SPACING_2G_MM: f64 = 62.0;
const DEFAULT_BEARING_SPACING_5G_MM: f64 = 30.0;
const DEFAULT_BEARING_SPACING_6G_MM: f64 = 25.0;
const FLOOR_CAL_MAX_RMS_DEG: f64 = 60.0;
const FLOOR_CAL_BEARING_CONFLICT_DEG: f64 = 30.0;
const FLOOR_CAL_RSSI_MISMATCH_DB: f64 = 15.0;
const FLOOR_CAL_RANGE_MISMATCH_M: f64 = 3.0;

#[derive(Debug, Clone, serde::Serialize)]
pub struct CalibrationConflict {
    pub kind: String,
    pub ap: String,
    pub band: String,
    pub target: String,
    pub target_ap: Option<String>,
    pub expected: String,
    pub observed: String,
    pub detail: String,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct CalibrationUpdate {
    pub ap: String,
    pub band: String,
    pub antenna_spacing_mm: f64,
    pub phase_offset_deg: f64,
    pub bearing_offset_deg: f64,
    pub previous_phase_offset_deg: f64,
    pub previous_bearing_offset_deg: f64,
    pub phase_delta_deg: f64,
    pub bearing_delta_deg: f64,
    pub residual_rms_deg: f64,
    pub observations: usize,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct CalibrationOutcome {
    pub solved: bool,
    pub updated: Vec<CalibrationUpdate>,
    pub skipped: Vec<String>,
    pub conflicts: Vec<CalibrationConflict>,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct VerifyProgress {
    pub floor: String,
    pub total_aps: usize,
    pub observed_aps: usize,
    pub total_pairs: usize,
    pub observed_pairs: usize,
    pub observations: usize,
}

fn default_bearing_spacing_mm(band: &str) -> f64 {
    match band {
        "2g" => DEFAULT_BEARING_SPACING_2G_MM,
        "6g" => DEFAULT_BEARING_SPACING_6G_MM,
        _ => DEFAULT_BEARING_SPACING_5G_MM,
    }
}

/// Count APs and directed AP-to-AP pairs on a floor and how many have
/// already contributed bearing observations, for the verify progress display.
pub fn floor_verify_progress(store: &StateStore, floor: &str, at: u64) -> VerifyProgress {
    let placements = crate::ui::ap_placements_snapshot(store, at);
    let floor_aps: Vec<(String, Vec<crate::neighbor::BssEntry>)> = crate::neighbor::all_ap_bss(store, at)
        .into_iter()
        .filter(|(ap, _)| placements.get(ap).is_some_and(|(fl, _)| fl == floor))
        .collect();
    let total_aps = floor_aps.iter().filter(|(ap, _)| placements.contains_key(ap)).count();
    let mut bss_info: HashMap<String, (String, u32, u32)> = HashMap::new();
    let mut radio_keys: std::collections::HashSet<(String, u32, u32)> =
        std::collections::HashSet::new();
    for (ap, bsses) in &floor_aps {
        for b in bsses {
            if b.bssid.is_empty() || b.channel == 0 || b.op_class == 0 {
                continue;
            }
            bss_info.insert(
                b.bssid.to_ascii_lowercase(),
                (ap.clone(), b.op_class, b.channel),
            );
            radio_keys.insert((ap.clone(), b.op_class, b.channel));
        }
    }
    let mut total_pairs = 0usize;
    for (obs_ap, obs_op, obs_ch) in &radio_keys {
        for (target_ap, target_op, target_ch) in &radio_keys {
            if target_ap != obs_ap && target_op == obs_op && target_ch == obs_ch {
                total_pairs += 1;
            }
        }
    }
    let mut observed_aps: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut observed_pairs: std::collections::HashSet<(String, String, u32, u32)> =
        std::collections::HashSet::new();
    let mut observations = 0usize;
    for (target_bssid, (target_ap, target_op, target_ch)) in &bss_info {
        for o in client_bearing_observations(store, target_bssid, at) {
            let obs_bssid = o.bssid.to_ascii_lowercase();
            let Some((obs_ap, obs_op, obs_ch)) = bss_info.get(&obs_bssid) else { continue };
            if obs_ap == target_ap {
                continue;
            }
            observations += 1;
            observed_aps.insert(obs_ap.clone());
            if obs_op == target_op && obs_ch == target_ch {
                observed_pairs.insert((
                    obs_ap.clone(),
                    target_ap.clone(),
                    *obs_op,
                    *obs_ch,
                ));
            }
        }
    }
    VerifyProgress {
        floor: floor.to_string(),
        total_aps,
        observed_aps: observed_aps.len(),
        total_pairs,
        observed_pairs: observed_pairs.len(),
        observations,
    }
}

/// Solve bearing calibration for every AP on a floor (or one AP when
/// `only_ap` is set) from AP-to-AP bearing observations. RSSI and range
/// observations are cross-checked against the floorplan; any conflict blocks
/// calibration and is reported with expected/observed values.
pub fn calibrate_floor_bearings(
    store: &StateStore,
    floor: &str,
    only_ap: Option<&str>,
    at: u64,
) -> Result<CalibrationOutcome, String> {
    let placements = crate::ui::ap_placements_snapshot(store, at);
    let floors = crate::rf::load_floorplans(store, at);
    let Some(fp) = floors.iter().find(|f| f.floor == floor) else {
        return Err(format!("unknown floor '{floor}'"));
    };
    let profiles = crate::rf::load_wall_profiles(store, at);
    let materials = crate::rf::load_materials(store, at);
    let anchors = anchor_table(store, at);
    let mut targets: HashMap<String, (String, f64, f64)> = HashMap::new();
    let mut observers: HashMap<String, (String, f64, f64, f64)> = HashMap::new();
    let mut bssid_freq: HashMap<String, f64> = HashMap::new();
    let mut bssid_band: HashMap<String, String> = HashMap::new();
    for (ap, bsses) in crate::neighbor::all_ap_bss(store, at) {
        let Some((fl, p)) = placements.get(&ap) else { continue };
        if fl != floor {
            continue;
        }
        let az = p.azimuth_deg.or(p.facing_deg).unwrap_or(0.0);
        for b in bsses {
            if b.bssid.is_empty() {
                continue;
            }
            let key = b.bssid.to_ascii_lowercase();
            targets.insert(key.clone(), (ap.clone(), p.x, p.y));
            observers.insert(key.clone(), (ap.clone(), p.x, p.y, az));
            let band = crate::neighbor::op_class_band(b.op_class).to_string();
            if let Some(freq) = crate::rf::band_frequency_hz(&band) {
                bssid_freq.insert(key.clone(), freq);
            }
            bssid_band.insert(key, band);
        }
    }
    let mut current: HashMap<String, HashMap<String, crate::rf::BearingCalibration>> = HashMap::new();
    for (_, (ap, _, _, _)) in &observers {
        if current.contains_key(ap) {
            continue;
        }
        let mut cals = HashMap::new();
        if let Some(v) = store.get(
            &StateKey::UserField { client: format!("ap:{ap}"), field: "fleet".into() },
            at,
        ) {
            if let Some(cal_json) = v.get("bearing_calibrations") {
                if let Ok(parsed) = serde_json::from_value::<
                    HashMap<String, crate::rf::BearingCalibration>,
                >(cal_json.clone()) {
                    cals = parsed;
                }
            }
        }
        current.insert(ap.clone(), cals);
    }
    let mut groups: HashMap<(String, String), Vec<(String, f64, f64, f64, f64, f64)>> = HashMap::new();
    for (target_bssid, (target_ap, tx, ty)) in &targets {
        let obs = client_bearing_observations(store, target_bssid, at);
        for o in obs {
            let Some((obs_ap, ox, oy, az)) = observers.get(&o.bssid.to_ascii_lowercase()) else { continue };
            if obs_ap == target_ap
                || !o.phase_deg.is_finite()
                || !o.sigma_deg.is_finite()
                || !o.frequency_mhz.is_finite()
                || !(BEARING_FREQ_MIN_MHZ..=BEARING_FREQ_MAX_MHZ).contains(&o.frequency_mhz)
            {
                continue;
            }
            let band = band_for_frequency_mhz(o.frequency_mhz).to_string();
            let phi = (tx - ox).atan2(-(ty - oy));
            groups.entry((obs_ap.clone(), band)).or_default().push((
                target_bssid.clone(), phi, o.phase_deg, o.sigma_deg, o.frequency_mhz, *az,
            ));
        }
    }
    let mut outcome = CalibrationOutcome {
        solved: false,
        updated: Vec::new(),
        skipped: Vec::new(),
        conflicts: Vec::new(),
    };
    // Cross-check RSSI and range observations of AP targets against geometry.
    for (target_bssid, (target_ap, tx, ty)) in &targets {
        let target_ap_name = target_ap.clone();
        for o in client_observations(store, target_bssid, at) {
            if o.rcpi == 0 {
                continue;
            }
            let Some((obs_ap, _, _, _)) = observers.get(&o.bssid.to_ascii_lowercase()) else { continue };
            if only_ap.is_some_and(|want| want != obs_ap.as_str()) {
                continue;
            }
            let Some((_, ax, ay, eirp)) = anchors.get(&o.bssid.to_ascii_lowercase()) else { continue };
            let freq_hz = bssid_freq
                .get(&o.bssid.to_ascii_lowercase())
                .copied()
                .unwrap_or(5_500_000_000.0);
            let d = ((tx - ax).powi(2) + (ty - ay).powi(2)).sqrt().max(0.25);
            let wall_db = crate::rf::path_wall_loss_db(
                fp, &profiles, &materials,
                crate::rf::Point2 { x: *ax, y: *ay },
                crate::rf::Point2 { x: *tx, y: *ty },
                freq_hz,
            );
            let pl_1m = 20.0 * (freq_hz / 1e6).log10() - 27.55;
            let predicted = eirp - (pl_1m + 10.0 * PATH_LOSS_EXPONENT * d.log10()) - wall_db;
            let observed = rcpi_to_dbm(o.rcpi);
            if (observed - predicted).abs() > FLOOR_CAL_RSSI_MISMATCH_DB {
                outcome.conflicts.push(CalibrationConflict {
                    kind: "rssi".into(),
                    ap: obs_ap.clone(),
                    band: bssid_band
                        .get(&o.bssid.to_ascii_lowercase())
                        .cloned()
                        .unwrap_or_else(|| band_for_frequency_mhz(freq_hz / 1e6).to_string()),
                    target: target_bssid.clone(),
                    target_ap: Some(target_ap_name.clone()),
                    expected: format!("{predicted:.1} dBm"),
                    observed: format!("{observed:.1} dBm"),
                    detail: format!(
                        "RSSI mismatch for {target_ap_name}: floorplan predicts {predicted:.1} dBm, measured {observed:.1} dBm (delta {:+.1} dB, tolerance ±{FLOOR_CAL_RSSI_MISMATCH_DB:.0} dB)",
                        observed - predicted
                    ),
                });
            }
        }
        for r in client_range_observations(store, target_bssid, at) {
            let Some((obs_ap, _, _, _)) = observers.get(&r.bssid.to_ascii_lowercase()) else { continue };
            if only_ap.is_some_and(|want| want != obs_ap.as_str()) {
                continue;
            }
            let Some((_, ax, ay, _)) = anchors.get(&r.bssid.to_ascii_lowercase()) else { continue };
            let expected = ((tx - ax).powi(2) + (ty - ay).powi(2)).sqrt();
            let tolerance = (r.error_m.max(1.0) * 3.0).max(FLOOR_CAL_RANGE_MISMATCH_M);
            if (r.distance_m - expected).abs() > tolerance {
                outcome.conflicts.push(CalibrationConflict {
                    kind: "range".into(),
                    ap: obs_ap.clone(),
                    band: bssid_band
                        .get(&r.bssid.to_ascii_lowercase())
                        .cloned()
                        .unwrap_or_else(|| "unknown".into()),
                    target: target_bssid.clone(),
                    target_ap: Some(target_ap_name.clone()),
                    expected: format!("{expected:.2} m"),
                    observed: format!("{:.2} m", r.distance_m),
                    detail: format!(
                        "Range mismatch for {target_ap_name}: floorplan distance {expected:.2} m, reported {:.2} m (delta {:+.2} m, tolerance {tolerance:.2} m)",
                        r.distance_m, r.distance_m - expected
                    ),
                });
            }
        }
    }
    for ((ap, band), list) in groups {
        if list.is_empty() {
            continue;
        }
        if only_ap.is_some_and(|want| want != ap) {
            continue;
        }
        let existing = current.get(&ap).and_then(|m| m.get(&band)).copied();
        let spacing = existing.map_or_else(|| default_bearing_spacing_mm(&band), |c| c.antenna_spacing_mm);
        let eval = |bo_deg: f64| -> (f64, f64) {
            let mut sum_sin = 0.0_f64;
            let mut sum_cos = 0.0_f64;
            let mut sum_w = 0.0_f64;
            for &(_, phi, phase_deg, sigma_deg, freq_mhz, az) in &list {
                let sigma = sigma_deg.clamp(BEARING_SIGMA_MIN_DEG, BEARING_SIGMA_MAX_DEG);
                let w = 1.0 / sigma.to_radians().powi(2);
                let scale = 2.0 * std::f64::consts::PI * (spacing / 1000.0)
                    * (freq_mhz * 1e6) / SPEED_OF_LIGHT_M_S;
                let broadside = (az + bo_deg).to_radians();
                let predicted = scale * (phi - broadside).sin();
                let diff = wrap_angle_deg(phase_deg - predicted.to_degrees()).to_radians();
                sum_sin += w * diff.sin();
                sum_cos += w * diff.cos();
                sum_w += w;
            }
            if !(sum_w > 0.0) {
                return (0.0, f64::INFINITY);
            }
            let phase_offset = wrap_angle_deg(sum_sin.atan2(sum_cos).to_degrees());
            let mut err = 0.0_f64;
            for &(_, phi, phase_deg, sigma_deg, freq_mhz, az) in &list {
                let sigma = sigma_deg.clamp(BEARING_SIGMA_MIN_DEG, BEARING_SIGMA_MAX_DEG);
                let w = 1.0 / sigma.to_radians().powi(2);
                let scale = 2.0 * std::f64::consts::PI * (spacing / 1000.0)
                    * (freq_mhz * 1e6) / SPEED_OF_LIGHT_M_S;
                let broadside = (az + bo_deg).to_radians();
                let predicted = scale * (phi - broadside).sin().to_degrees();
                let residual = wrap_angle_deg(phase_deg - predicted - phase_offset);
                err += w * residual.to_radians().powi(2);
            }
            (phase_offset, (err / sum_w).sqrt().to_degrees())
        };
        if list.len() < 2 {
            outcome.skipped.push(format!("{ap} {band}: insufficient bearing observations ({})", list.len()));
            continue;
        }
        let mut best_bo = 0.0_f64;
        let mut best_phase = 0.0_f64;
        let mut best_rms = f64::INFINITY;
        let mut deg = -180.0_f64;
        while deg < 180.0 {
            let (ph, rms) = eval(deg);
            if rms < best_rms {
                best_rms = rms;
                best_bo = deg;
                best_phase = ph;
            }
            deg += 1.0;
        }
        let mut fine = best_bo - 1.0;
        while fine <= best_bo + 1.0 {
            let (ph, rms) = eval(fine);
            if rms < best_rms {
                best_rms = rms;
                best_bo = fine;
                best_phase = ph;
            }
            fine += 0.1;
        }
        if !best_rms.is_finite() || best_rms > FLOOR_CAL_MAX_RMS_DEG {
            outcome.conflicts.push(CalibrationConflict {
                kind: "bearing".into(),
                ap: ap.clone(),
                band: band.clone(),
                target: "multiple".into(),
                target_ap: None,
                expected: format!("residual <= {FLOOR_CAL_MAX_RMS_DEG:.0} deg"),
                observed: format!("{best_rms:.1} deg"),
                detail: format!("AP-to-AP bearing observations disagree with floorplan geometry (RMS {best_rms:.1} deg)"),
            });
            continue;
        }
        let scale_cache: HashMap<u64, f64> = list
            .iter()
            .map(|(_, _, _, _, freq, _)| {
                let key = freq.to_bits();
                let scale = 2.0 * std::f64::consts::PI * (spacing / 1000.0)
                    * (*freq * 1e6) / SPEED_OF_LIGHT_M_S;
                (key, scale)
            })
            .collect();
        let mut conflict_found = false;
        for (target_bssid, phi, phase_deg, sigma_deg, freq_mhz, az) in &list {
            let sigma = sigma_deg.clamp(BEARING_SIGMA_MIN_DEG, BEARING_SIGMA_MAX_DEG);
            let scale = scale_cache.get(&freq_mhz.to_bits()).copied().unwrap_or(0.0);
            let broadside = (az + best_bo).to_radians();
            let predicted = scale * (*phi - broadside).sin().to_degrees();
            let residual = wrap_angle_deg(*phase_deg - predicted - best_phase);
            if residual.abs() > (FLOOR_CAL_BEARING_CONFLICT_DEG).max(sigma * 3.0) {
                outcome.conflicts.push(CalibrationConflict {
                    kind: "bearing".into(),
                    ap: ap.clone(),
                    band: band.clone(),
                    target: target_bssid.clone(),
                    target_ap: targets.get(target_bssid).map(|(name, _, _)| name.clone()),
                    expected: format!("{:.1} deg", predicted + best_phase),
                    observed: format!("{phase_deg:.1} deg"),
                    detail: format!("Bearing residual {residual:+.1} deg exceeds tolerance for target {target_bssid}"),
                });
                conflict_found = true;
            }
        }
        if conflict_found {
            continue;
        }
        let cal = crate::rf::BearingCalibration {
            antenna_spacing_mm: spacing,
            phase_offset_deg: best_phase,
            bearing_offset_deg: wrap_angle_deg(best_bo),
        };
        cal.validate(&format!("AP '{ap}': bearing '{band}'"))?;
        let previous_phase = existing.map_or(0.0, |c| c.phase_offset_deg);
        let previous_bearing = existing.map_or(0.0, |c| c.bearing_offset_deg);
        outcome.updated.push(CalibrationUpdate {
            ap,
            band,
            antenna_spacing_mm: cal.antenna_spacing_mm,
            phase_offset_deg: cal.phase_offset_deg,
            bearing_offset_deg: cal.bearing_offset_deg,
            previous_phase_offset_deg: previous_phase,
            previous_bearing_offset_deg: previous_bearing,
            phase_delta_deg: wrap_angle_deg(cal.phase_offset_deg - previous_phase),
            bearing_delta_deg: wrap_angle_deg(cal.bearing_offset_deg - previous_bearing),
            residual_rms_deg: best_rms,
            observations: list.len(),
        });
    }
    outcome.updated.sort_by(|a, b| a.ap.cmp(&b.ap).then_with(|| a.band.cmp(&b.band)));
    outcome.skipped.sort();
    outcome.conflicts.sort_by(|a, b| {
        a.kind.cmp(&b.kind).then_with(|| a.ap.cmp(&b.ap)).then_with(|| a.target.cmp(&b.target))
    });
    outcome.solved = outcome.conflicts.is_empty() && !outcome.updated.is_empty();
    if !outcome.conflicts.is_empty() {
        outcome.updated.clear();
    }
    Ok(outcome)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn anchors() -> HashMap<String, (String, f64, f64, f64)> {
        let mut m = HashMap::new();
        // EIRP 23 dBm; at n=3, rx=-23-dB loss... pick distances:
        // d=10m → loss = 23-rcpi_dbm. FSPL@5G/10m ≈ 66 dB → rx ≈ -43 dBm → rcpi ≈ 134
        m.insert("aa:aa:aa:aa:aa:01".into(), ("1".into(), 0.0, 0.0, 23.0));
        m.insert("aa:aa:aa:aa:aa:02".into(), ("1".into(), 20.0, 0.0, 23.0));
        m.insert("aa:aa:aa:aa:aa:03".into(), ("1".into(), 0.0, 20.0, 23.0));
        m
    }

    /// Loss model used to synthesize consistent observations in tests.
    fn loss_db(d_m: f64) -> f64 {
        // FSPL @5.5GHz + n=3 excess beyond 1m reference: simple log model
        40.0 + 30.0 * d_m.max(1.0).log10() * 3.0 / 3.0 // 40 dB @1m, 30/decade
    }

    fn obs_for(anchors: &HashMap<String, (String, f64, f64, f64), impl std::hash::BuildHasher>, x: f64, y: f64) -> Vec<Observation> {
        anchors
            .iter()
            .map(|(bssid, (_, ax, ay, eirp))| {
                let d = ((x - ax).powi(2) + (y - ay).powi(2)).sqrt().max(0.5);
                let rx = eirp - loss_db(d);
                let rcpi = ((rx + 110.0) * 2.0).round() as u32;
                Observation { bssid: bssid.clone(), rcpi }
            })
            .collect()
    }

    fn three_anchor_store() -> StateStore {
        use crate::rf::{ApPlacement, Floorplan};
        let store = StateStore::new("locate-fusion");
        let fp = Floorplan {
            floor: "0".into(), site: String::new(), holes: vec![], name: "Lab".into(),
            width_m: 20.0, height_m: 20.0, image_svg: None,
            background: None,
            walls: Vec::new(),
            ap_placements: vec![
                ApPlacement {
                    ap: "ap1".into(), x: 1.0, y: 1.0, height_m: 3.0,
                    facing_deg: None, azimuth_deg: None, elevation_deg: Some(-90.0),
                    tx_power_dbm: Some(20.0), antenna_gain_dbi: Some(3.0), antenna_profile: None,
                },
                ApPlacement {
                    ap: "ap2".into(), x: 19.0, y: 1.0, height_m: 3.0,
                    facing_deg: None, azimuth_deg: None, elevation_deg: Some(-90.0),
                    tx_power_dbm: Some(20.0), antenna_gain_dbi: Some(3.0), antenna_profile: None,
                },
                ApPlacement {
                    ap: "ap3".into(), x: 1.0, y: 19.0, height_m: 3.0,
                    facing_deg: None, azimuth_deg: None, elevation_deg: Some(-90.0),
                    tx_power_dbm: Some(20.0), antenna_gain_dbi: Some(3.0), antenna_profile: None,
                },
            ],
            areas: Vec::new(),
            default_wall_profile: None, default_wall_attenuation_db: 3.0,
            floor_attenuation_db: 12.0,
        };
        crate::rf::save_floorplan(&store, &fp).unwrap();
        for (ap, bssid) in [
            ("ap1", "02:00:00:00:00:01"),
            ("ap2", "02:00:00:00:00:02"),
            ("ap3", "02:00:00:00:00:03"),
        ] {
            crate::neighbor::set_ap_bss(&store, ap, &[crate::neighbor::BssEntry {
                iface: "w2v5".into(), bssid: bssid.into(), ssid: "net".into(),
                op_class: 81, channel: 1, ftm_responder: true,
            }]);
        }
        store
    }

    fn rcpi_observations_at(anchors: &HashMap<String, (String, f64, f64, f64)>, x: f64, y: f64) -> Vec<Observation> {
        let pl1m = 20.0 * 2437.0_f64.log10() - 27.55;
        anchors.iter().map(|(bssid, (_, ax, ay, eirp))| {
            let d = ((x - ax).powi(2) + (y - ay).powi(2)).sqrt().max(0.25);
            let rx = eirp - (pl1m + 10.0 * PATH_LOSS_EXPONENT * d.log10());
            Observation {
                bssid: bssid.clone(),
                rcpi: ((rx + 110.0) * 2.0).round().clamp(0.0, 220.0) as u32,
            }
        }).collect()
    }

    fn range_observations_at(anchors: &HashMap<String, (String, f64, f64, f64)>, x: f64, y: f64) -> Vec<RangeObservation> {
        anchors.iter().map(|(bssid, (_, ax, ay, _))| RangeObservation {
            bssid: bssid.clone(),
            distance_m: ((x - ax).powi(2) + (y - ay).powi(2)).sqrt(),
            error_m: 0.5,
            method: "ftm".into(),
        }).collect()
    }

    fn distance_to(fix: &Fix, x: f64, y: f64) -> f64 {
        ((fix.x - x).powi(2) + (fix.y - y).powi(2)).sqrt()
    }

    #[test]
    fn rcpi_conversion() {
        crate::assert_f64_eq!(rcpi_to_dbm(0), -110.0);
        crate::assert_f64_eq!(rcpi_to_dbm(140), -40.0);
        crate::assert_f64_eq!(rcpi_to_dbm(220), 0.0); // RCPI saturates at 220
        crate::assert_f64_eq!(rcpi_to_dbm(255), 0.0); // clamped into range
    }

    #[test]
    fn three_anchors_fix_near_truth() {
        let a = anchors();
        let fix = laterate(&obs_for(&a, 7.0, 5.0), &a).expect("3 anchors fix");
        assert!((fix.x - 7.0).abs() < 1.5, "x {}", fix.x);
        assert!((fix.y - 5.0).abs() < 1.5, "y {}", fix.y);
        assert!(fix.radius_m < 12.0, "radius {}", fix.radius_m);
        assert_eq!(fix.floor, "1");
        assert_eq!(fix.anchors.len(), 3);
    }

    #[test]
    fn wall_aware_region_does_not_cross_attenuating_wall() {
        use crate::rf::{ApPlacement, Floorplan, Point2, Wall};
        let store = StateStore::new("t");
        let fp = Floorplan {
            floor: "0".into(), site: String::new(), holes: vec![], name: "Lab".into(),
            width_m: 12.0, height_m: 12.0, image_svg: None,
            background: None,
            walls: vec![Wall {
                id: "w1".into(),
                start: Point2 { x: 5.0, y: 0.0 },
                end: Point2 { x: 5.0, y: 12.0 },
                profile: Some("concrete".into()),
                attenuation_db: None,
            }],
            ap_placements: vec![ApPlacement {
                ap: "ap1".into(), x: 1.0, y: 1.0, height_m: 3.0,
                facing_deg: None, azimuth_deg: None, elevation_deg: Some(-90.0),
                tx_power_dbm: Some(20.0), antenna_gain_dbi: Some(3.0), antenna_profile: None,
            }],
            areas: Vec::new(),
            default_wall_profile: None, default_wall_attenuation_db: 3.0,
            floor_attenuation_db: 12.0,
        };
        crate::rf::save_floorplan(&store, &fp).unwrap();
        crate::neighbor::set_ap_bss(&store, "ap1", &[crate::neighbor::BssEntry {
            iface: "w2v102".into(), bssid: "02:00:00:00:00:01".into(),
            ssid: "net".into(), op_class: 83, channel: 1,
            ftm_responder: false,
        }]);
        // Client at (3, 5): 4.47 m from the AP, on the AP side of the wall.
        let d = ((3.0_f64 - 1.0).powi(2) + (5.0_f64 - 1.0).powi(2)).sqrt();
        let pl1m = 20.0 * (2437.0_f64).log10() - 27.55;
        let rx = 23.0 - (pl1m + 30.0 * d.log10());
        let rcpi = ((rx + 110.0) * 2.0).round() as u32;
        let obs = vec![Observation { bssid: "02:00:00:00:00:01".into(), rcpi }];
        let fix = localize(&store, &obs, crate::now_ms()).expect("wall-aware fix");
        assert!(fix.wall_aware);
        assert!(!fix.region.is_empty(), "region polygons required");
        let max_x = fix.region.iter().flatten().map(|p| p[0]).fold(0.0_f64, f64::max);
        assert!(max_x <= 5.5, "region must not extend behind concrete wall: max_x={max_x}");
    }

    #[test]
    fn clustered_anchors_widen_certainty_radius() {
        // APs right next to each other: similar ranges and a near-singular
        // geometry, so the ring must grow despite small residuals.
        let mut a = HashMap::new();
        a.insert("aa:aa:aa:aa:aa:01".into(), ("1".into(), 0.0, 0.0, 23.0));
        a.insert("aa:aa:aa:aa:aa:02".into(), ("1".into(), 1.0, 0.0, 23.0));
        a.insert("aa:aa:aa:aa:aa:03".into(), ("1".into(), 0.0, 1.0, 23.0));
        let fix = laterate(&obs_for(&a, 10.0, 10.0), &a).expect("fix");
        assert!(fix.radius_m >= 20.0, "clustered anchors must widen radius: {}", fix.radius_m);
    }

    #[test]
    fn two_anchors_fix_with_wide_radius() {
        let mut a = anchors();
        a.remove("aa:aa:aa:aa:aa:03");
        let obs: Vec<Observation> = obs_for(&a, 7.0, 5.0)
            .into_iter()
            .filter(|o| o.bssid != "aa:aa:aa:aa:aa:03")
            .collect();
        let fix = laterate(&obs, &a).expect("2 anchors fix");
        assert!(fix.radius_m >= 6.0, "2-anchor radius must be wide");
    }

    #[test]
    fn unknown_and_dead_anchors_are_ignored() {
        let mut a = anchors();
        let mut obs = obs_for(&a, 7.0, 5.0);
        obs.push(Observation { bssid: "ff:ff:ff:ff:ff:ff".into(), rcpi: 100 });
        obs.push(Observation { bssid: "aa:aa:aa:aa:aa:01".into(), rcpi: 0 });
        a.remove("aa:aa:aa:aa:aa:03");
        // one live anchor + junk → no fix
        let obs2: Vec<Observation> = obs
            .iter()
            .filter(|o| o.bssid != "aa:aa:aa:aa:aa:02")
            .cloned()
            .collect();
        assert!(laterate(&obs2, &a).is_none());
    }

    #[test]
    fn observations_expire_and_roundtrip() {
        let store = StateStore::new("t");
        record_observations(
            &store,
            "02:00:00:00:00:01",
            &[Observation { bssid: "AA:AA:AA:AA:AA:01".into(), rcpi: 120 }],
        );
        let now = crate::now_ms();
        let obs = client_observations(&store, "02:00:00:00:00:01", now);
        assert_eq!(obs.len(), 1);
        assert_eq!(obs[0].bssid, "aa:aa:aa:aa:aa:01", "normalized lowercase");
        assert_eq!(obs[0].rcpi, 120);
        // far future: expired
        assert!(client_observations(&store, "02:00:00:00:00:01", now + 700_000).is_empty());
    }

    #[test]
    fn range_observations_expire_and_roundtrip() {
        let store = StateStore::new("t");
        record_range_observations(
            &store,
            "02:00:00:00:00:01",
            &[
                RangeObservation {
                    bssid: "AA:AA:AA:AA:AA:01".into(),
                    distance_m: 4.5,
                    error_m: 1.0,
                    method: "11az".into(),
                },
                RangeObservation {
                    bssid: "aa:aa:aa:aa:aa:02".into(),
                    distance_m: 0.0,
                    error_m: 1.0,
                    method: "ftm".into(),
                },
            ],
        );
        let now = crate::now_ms();
        let ranges = client_range_observations(&store, "02:00:00:00:00:01", now);
        assert_eq!(ranges.len(), 1);
        assert_eq!(ranges[0].bssid, "aa:aa:aa:aa:aa:01");
        assert_eq!(ranges[0].method, "ngp");
        assert!((ranges[0].distance_m - 4.5).abs() < 1e-9);
        assert!(client_range_observations(&store, "02:00:00:00:00:01", now + 700_000).is_empty());
    }

    #[test]
    fn bearing_observations_expire_and_roundtrip() {
        let store = StateStore::new("t");
        record_bearing_observations(
            &store,
            "02:00:00:00:00:01",
            &[
                BearingObservation {
                    bssid: "AA:AA:AA:AA:AA:01".into(),
                    phase_deg: 370.0,
                    sigma_deg: 15.0,
                    frequency_mhz: 5180.0,
                    method: "cfr".into(),
                },
                BearingObservation {
                    bssid: "aa:aa:aa:aa:aa:02".into(),
                    phase_deg: 0.0,
                    sigma_deg: 15.0,
                    frequency_mhz: 100.0,
                    method: "cfr".into(),
                },
                BearingObservation {
                    bssid: "aa:aa:aa:aa:aa:03".into(),
                    phase_deg: 0.0,
                    sigma_deg: 15.0,
                    frequency_mhz: 5180.0,
                    method: "bogus".into(),
                },
            ],
        );
        let now = crate::now_ms();
        let bearings = client_bearing_observations(&store, "02:00:00:00:00:01", now);
        assert_eq!(bearings.len(), 1);
        assert_eq!(bearings[0].bssid, "aa:aa:aa:aa:aa:01");
        assert_eq!(bearings[0].method, "cfr");
        assert!((bearings[0].phase_deg - 10.0).abs() < 1e-9, "wrapped phase");
        assert!(client_bearing_observations(&store, "02:00:00:00:00:01", now + 700_000).is_empty());
    }

    fn seed_bearing_calibrations(store: &StateStore, spacing_mm: f64, offset_deg: f64) {
        for ap in ["ap1", "ap2", "ap3"] {
            store.set_local(
                StateKey::UserField { client: format!("ap:{ap}"), field: "fleet".into() },
                serde_json::json!({
                    "bearing_calibrations": {
                        "2g": {
                            "antenna_spacing_mm": spacing_mm,
                            "phase_offset_deg": offset_deg,
                            "bearing_offset_deg": 0.0
                        }
                    }
                }),
                None,
            );
        }
    }

    fn bearing_observations_at(
        anchors: &HashMap<String, (String, f64, f64, f64)>,
        x: f64,
        y: f64,
        spacing_mm: f64,
        offset_deg: f64,
    ) -> Vec<BearingObservation> {
        let freq_mhz = 2437.0;
        let scale = 2.0 * std::f64::consts::PI * (spacing_mm / 1000.0)
            * (freq_mhz * 1e6) / SPEED_OF_LIGHT_M_S;
        anchors.iter().map(|(bssid, (_, ax, ay, _))| {
            let phi = (x - ax).atan2(-(y - ay));
            let phase_deg = (scale * phi.sin() + offset_deg.to_radians()).to_degrees();
            BearingObservation {
                bssid: bssid.clone(),
                phase_deg,
                sigma_deg: 8.0,
                frequency_mhz: freq_mhz,
                method: "cfr".into(),
            }
        }).collect()
    }

    #[test]
    fn fused_bearings_resolve_position_with_calibration() {
        let store = three_anchor_store();
        let now = crate::now_ms();
        let anchors = anchor_table(&store, now);
        let truth = (7.0, 9.0);
        seed_bearing_calibrations(&store, 30.0, 17.0);
        let bearings = bearing_observations_at(&anchors, truth.0, truth.1, 30.0, 17.0);

        let fix = localize_with_bearings(&store, &[], &[], &bearings, now)
            .expect("bearing-only fix");
        assert!(fix.wall_aware);
        assert!(distance_to(&fix, truth.0, truth.1) < 2.5,
                "three calibrated bearings must resolve the mirror branches: {fix:?}");
        assert_eq!(fix.anchors.len(), 3);

        let client = "02:00:00:00:00:77";
        record_bearing_observations(&store, client, &bearings);
        let vectors = client_bearing_vectors(&store, client, now);
        assert_eq!(vectors.len(), 3);
        for v in &vectors {
            assert_eq!(v.floor, "0");
            assert_eq!(v.rays_deg.len(), 2, "two-chain array has two mirror rays: {v:?}");
            assert_eq!(v.method, "cfr");
        }
        // AP1 sees the client at atan2(6, -8) ~= 143.13 deg; its mirror
        // branch is 36.87 deg.
        let ap1 = vectors.iter().find(|v| v.bssid == "02:00:00:00:00:01").unwrap();
        assert!(ap1.rays_deg.iter().any(|d| (*d - 143.0).abs() <= 1.5), "{:?}", ap1.rays_deg);
        assert!(ap1.rays_deg.iter().any(|d| (*d - 37.0).abs() <= 1.5), "{:?}", ap1.rays_deg);

        // A wrong phase offset without calibration is not used: the same
        // observations with calibration removed fall back to no fix.
        let store2 = three_anchor_store();
        let fix_missing = localize_with_bearings(&store2, &[], &[], &bearings, now);
        assert!(fix_missing.is_none(), "uncalibrated APs must not invent bearings");
    }

    #[test]
    fn anchor_rows_expose_range_rssi_and_bearing_vectors() {
        let store = three_anchor_store();
        let now = crate::now_ms();
        let anchors = anchor_table(&store, now);
        let truth = (7.0, 9.0);
        seed_bearing_calibrations(&store, 30.0, 0.0);
        let client = "02:00:00:00:00:78";
        record_observations(&store, client, &rcpi_observations_at(&anchors, truth.0, truth.1));
        record_range_observations(&store, client, &range_observations_at(&anchors, truth.0, truth.1));
        record_bearing_observations(&store, client,
            &bearing_observations_at(&anchors, truth.0, truth.1, 30.0, 0.0));
        let rows = client_anchor_rows(&store, client, now, Some("ap1"), Some(-55.0));
        assert_eq!(rows.len(), 3);
        for row in &rows {
            assert!(!row.ap.is_empty(), "AP name mapped from BSSID: {row:?}");
            assert_eq!(row.floor.as_deref(), Some("0"));
            assert!(row.range_m.is_some());
            assert!(row.client_rssi_dbm.is_some());
            assert_eq!(row.bearing_rays_deg.len(), 2, "2x2 array gives two solutions: {row:?}");
            if row.ap == "ap1" {
                assert_eq!(row.ap_rssi_dbm, Some(-55.0));
            } else {
                assert_eq!(row.ap_rssi_dbm, None);
            }
        }
    }

    #[test]
    fn floor_bearing_calibration_solves_all_aps_from_ap_to_ap_observations() {
        let store = StateStore::new("floor-cal");
        let now = crate::now_ms();
        let fp = crate::rf::Floorplan {
            floor: "1".into(), site: "s".into(), holes: vec![], name: "F".into(),
            width_m: 30.0, height_m: 30.0, image_svg: None, background: None,
            walls: vec![], areas: Vec::new(), default_wall_profile: None,
            default_wall_attenuation_db: 3.0, floor_attenuation_db: 12.0,
            ap_placements: vec![
                crate::rf::ApPlacement {
                    ap: "ap1".into(), x: 0.0, y: 0.0, height_m: 3.0,
                    facing_deg: None, azimuth_deg: Some(0.0), elevation_deg: Some(-90.0),
                    tx_power_dbm: Some(20.0), antenna_gain_dbi: Some(3.0), antenna_profile: None,
                },
                crate::rf::ApPlacement {
                    ap: "ap2".into(), x: 10.0, y: 0.0, height_m: 3.0,
                    facing_deg: None, azimuth_deg: Some(0.0), elevation_deg: Some(-90.0),
                    tx_power_dbm: Some(20.0), antenna_gain_dbi: Some(3.0), antenna_profile: None,
                },
                crate::rf::ApPlacement {
                    ap: "ap3".into(), x: 0.0, y: 10.0, height_m: 3.0,
                    facing_deg: None, azimuth_deg: Some(0.0), elevation_deg: Some(-90.0),
                    tx_power_dbm: Some(20.0), antenna_gain_dbi: Some(3.0), antenna_profile: None,
                },
            ],
        };
        crate::rf::save_floorplan(&store, &fp).unwrap();
        for (ap, bssid) in [("ap1", "02:00:00:00:00:01"), ("ap2", "02:00:00:00:00:02"), ("ap3", "02:00:00:00:00:03")] {
            crate::neighbor::set_ap_bss(&store, ap, &[crate::neighbor::BssEntry {
                iface: "w5".into(), bssid: bssid.into(), ssid: "net".into(),
                op_class: 128, channel: 36, ftm_responder: false,
            }]);
        }
        let true_phase = 20.0_f64;
        let true_bearing = 10.0_f64;
        let spacing_m = 0.030_f64;
        let freq_mhz = 5180.0_f64;
        let scale = 2.0 * std::f64::consts::PI * spacing_m * (freq_mhz * 1e6)
            / SPEED_OF_LIGHT_M_S;
        let broadside = (0.0 + true_bearing).to_radians();
        for (target_bssid, tx, ty) in [
            ("02:00:00:00:00:02", 10.0_f64, 0.0_f64),
            ("02:00:00:00:00:03", 0.0_f64, 10.0_f64),
        ] {
            let phi = (tx - 0.0_f64).atan2(-(ty - 0.0_f64));
            let predicted = scale * (phi - broadside).sin();
            let phase = wrap_angle_deg(predicted.to_degrees() + true_phase);
            record_bearing_observations(
                &store,
                target_bssid,
                &[BearingObservation {
                    bssid: "02:00:00:00:00:01".into(),
                    phase_deg: phase,
                    sigma_deg: 5.0,
                    frequency_mhz: freq_mhz,
                    method: "csi".into(),
                }],
            );
        }
        let outcome = calibrate_floor_bearings(&store, "1", None, now).unwrap();
        assert!(outcome.solved, "conflicts: {:?}", outcome.conflicts);
        let cal = outcome
            .updated
            .iter()
            .find(|u| u.ap == "ap1" && u.band == "5g")
            .expect("ap1 5g calibration solved");
        assert!((cal.antenna_spacing_mm - 30.0).abs() < 1e-9);
        assert!((cal.phase_offset_deg - true_phase).abs() < 2.0, "{cal:?}");
        assert!((cal.bearing_offset_deg - true_bearing).abs() < 2.0, "{cal:?}");
        let only = calibrate_floor_bearings(&store, "1", Some("ap1"), now).unwrap();
        assert_eq!(only.updated.len(), 1, "single-AP calibration must only update ap1: {only:?}");
        assert_eq!(only.updated[0].ap, "ap1");
    }

    #[test]
    fn floor_bearing_calibration_reports_rssi_and_range_conflicts_and_blocks_updates() {
        let store = StateStore::new("floor-cal-conflict");
        let now = crate::now_ms();
        let fp = crate::rf::Floorplan {
            floor: "1".into(), site: "s".into(), holes: vec![], name: "F".into(),
            width_m: 30.0, height_m: 30.0, image_svg: None, background: None,
            walls: vec![], areas: Vec::new(), default_wall_profile: None,
            default_wall_attenuation_db: 3.0, floor_attenuation_db: 12.0,
            ap_placements: vec![
                crate::rf::ApPlacement {
                    ap: "ap1".into(), x: 0.0, y: 0.0, height_m: 3.0,
                    facing_deg: None, azimuth_deg: Some(0.0), elevation_deg: Some(-90.0),
                    tx_power_dbm: Some(20.0), antenna_gain_dbi: Some(3.0), antenna_profile: None,
                },
                crate::rf::ApPlacement {
                    ap: "ap2".into(), x: 10.0, y: 0.0, height_m: 3.0,
                    facing_deg: None, azimuth_deg: Some(0.0), elevation_deg: Some(-90.0),
                    tx_power_dbm: Some(20.0), antenna_gain_dbi: Some(3.0), antenna_profile: None,
                },
                crate::rf::ApPlacement {
                    ap: "ap3".into(), x: 0.0, y: 10.0, height_m: 3.0,
                    facing_deg: None, azimuth_deg: Some(0.0), elevation_deg: Some(-90.0),
                    tx_power_dbm: Some(20.0), antenna_gain_dbi: Some(3.0), antenna_profile: None,
                },
            ],
        };
        crate::rf::save_floorplan(&store, &fp).unwrap();
        for (ap, bssid) in [("ap1", "02:00:00:00:00:01"), ("ap2", "02:00:00:00:00:02"), ("ap3", "02:00:00:00:00:03")] {
            crate::neighbor::set_ap_bss(&store, ap, &[crate::neighbor::BssEntry {
                iface: "w5".into(), bssid: bssid.into(), ssid: "net".into(),
                op_class: 128, channel: 36, ftm_responder: false,
            }]);
        }
        for target_bssid in ["02:00:00:00:00:02", "02:00:00:00:00:03"] {
            record_bearing_observations(
                &store,
                target_bssid,
                &[BearingObservation {
                    bssid: "02:00:00:00:00:01".into(),
                    phase_deg: 10.0,
                    sigma_deg: 5.0,
                    frequency_mhz: 5180.0,
                    method: "csi".into(),
                }],
            );
        }
        // ap1 hears ap2 far too strongly for 10 m, and reports ap3 30 m away.
        record_observations(
            &store,
            "02:00:00:00:00:02",
            &[Observation { bssid: "02:00:00:00:00:01".into(), rcpi: 220 }],
        );
        record_range_observations(
            &store,
            "02:00:00:00:00:03",
            &[RangeObservation {
                bssid: "02:00:00:00:00:01".into(),
                distance_m: 30.0,
                error_m: 1.0,
                method: "ftm".into(),
            }],
        );
        let progress = floor_verify_progress(&store, "1", now);
        assert_eq!(progress.total_aps, 3);
        assert_eq!(progress.total_pairs, 6);
        assert_eq!(progress.observed_aps, 1);
        assert_eq!(progress.observed_pairs, 2);
        assert_eq!(progress.observations, 2);
        let outcome = calibrate_floor_bearings(&store, "1", None, now).unwrap();
        assert!(!outcome.solved, "conflicts must block calibration: {outcome:?}");
        assert!(outcome.updated.is_empty(), "no calibration updates on conflict: {outcome:?}");
        let rssi = outcome.conflicts.iter().find(|c| c.kind == "rssi").expect("RSSI conflict");
        assert_eq!(rssi.ap, "ap1");
        assert_eq!(rssi.target_ap.as_deref(), Some("ap2"));
        assert!(rssi.detail.contains("floorplan predicts"));
        assert!(rssi.detail.contains("measured"));
        let range = outcome.conflicts.iter().find(|c| c.kind == "range").expect("range conflict");
        assert_eq!(range.ap, "ap1");
        assert_eq!(range.target_ap.as_deref(), Some("ap3"));
        assert!(range.detail.contains("floorplan distance 10.00 m"));
        assert!(range.detail.contains("reported 30.00 m"));
    }

    #[test]
    fn multiple_bearing_observations_aggregate_to_tighter_vector() {
        let store = three_anchor_store();
        let now = crate::now_ms();
        let anchors = anchor_table(&store, now);
        let truth = (7.0, 9.0);
        seed_bearing_calibrations(&store, 30.0, 0.0);
        let client = "02:00:00:00:00:7b";
        let bearings = bearing_observations_at(&anchors, truth.0, truth.1, 30.0, 0.0);
        let ap1 = bearings.iter().find(|b| b.bssid == "02:00:00:00:00:01").unwrap().clone();
        let batch = vec![
            BearingObservation { sigma_deg: 20.0, ..ap1.clone() },
            BearingObservation { sigma_deg: 20.0, ..ap1.clone() },
            BearingObservation { sigma_deg: 20.0, ..ap1.clone() },
            BearingObservation { sigma_deg: 20.0, ..ap1 },
        ];
        record_bearing_observations(&store, client, &batch);
        let stored = client_bearing_observations(&store, client, now);
        assert_eq!(stored.len(), 4);
        let vectors = client_bearing_vectors(&store, client, now);
        assert_eq!(vectors.len(), 1);
        assert!(vectors[0].sigma_deg < 20.0, "batch must tighten sigma: {:?}", vectors[0]);
        assert_eq!(vectors[0].rays_deg.len(), 2);
    }

    #[test]
    fn anchor_rows_derive_rssi_range_without_ftm() {
        let store = three_anchor_store();
        let now = crate::now_ms();
        let anchors = anchor_table(&store, now);
        let truth = (7.0, 9.0);
        let client = "02:00:00:00:00:79";
        record_observations(&store, client, &rcpi_observations_at(&anchors, truth.0, truth.1));
        let rows = client_anchor_rows(&store, client, now, Some("ap1"), Some(-55.0));
        assert_eq!(rows.len(), 3);
        for row in &rows {
            assert!(row.range_m.is_some(), "RCPI yields a fallback distance: {row:?}");
            assert_eq!(row.range_method.as_deref(), Some("rssi"), "{row:?}");
            assert!(row.bearing_rays_deg.is_empty());
        }
    }

    #[test]
    fn anchor_rows_derive_ap_rssi_range_when_client_report_missing() {
        let store = three_anchor_store();
        let now = crate::now_ms();
        let anchors = anchor_table(&store, now);
        let truth = (7.0, 9.0);
        seed_bearing_calibrations(&store, 30.0, 0.0);
        let client = "02:00:00:00:00:7a";
        let bearings = bearing_observations_at(&anchors, truth.0, truth.1, 30.0, 0.0);
        let ap1 = bearings.iter().find(|b| b.bssid == "02:00:00:00:00:01").unwrap();
        record_bearing_observations(&store, client, std::slice::from_ref(ap1));
        let rows = client_anchor_rows(&store, client, now, Some("ap1"), Some(-55.0));
        let row = rows.iter().find(|r| r.ap == "ap1")
            .expect("serving anchor row");
        assert_eq!(row.ap, "ap1");
        assert_eq!(row.client_rssi_dbm, None);
        assert_eq!(row.ap_rssi_dbm, Some(-55.0));
        assert!(row.range_m.is_some(), "AP RSSI yields a fallback distance: {row:?}");
        assert_eq!(row.range_method.as_deref(), Some("rssi-ap"));
    }

    #[test]
    fn fused_rrm_and_ranges_use_both_sources() {
        let store = three_anchor_store();
        let now = crate::now_ms();
        let anchors = anchor_table(&store, now);
        let truth = (7.0, 9.0);
        let wrong = (15.0, 15.0);

        let ranges_truth = range_observations_at(&anchors, truth.0, truth.1);
        let ranges_wrong = range_observations_at(&anchors, wrong.0, wrong.1);
        let rcpi_truth = rcpi_observations_at(&anchors, truth.0, truth.1);
        let rcpi_wrong = rcpi_observations_at(&anchors, wrong.0, wrong.1);

        // Ranging alone produces a tight fix.
        let range_only = localize_with_ranges(&store, &[], &ranges_truth, now)
            .expect("range-only fix");
        assert!(distance_to(&range_only, truth.0, truth.1) < 1.5, "range-only {range_only:?}");

        // Ranging present: RRM still contributes (not a fallback).
        let range_wrong = localize_with_ranges(&store, &[], &ranges_wrong, now)
            .expect("wrong range fix");
        let fused_rrm = localize_with_ranges(&store, &rcpi_truth, &ranges_wrong, now)
            .expect("fused RRM + range fix");
        assert!(
            distance_to(&fused_rrm, truth.0, truth.1)
                < distance_to(&range_wrong, truth.0, truth.1),
            "RRM must pull the range-only fix toward the RRM position: fused={fused_rrm:?} range={range_wrong:?}"
        );

        // RRM present: ranging still contributes (not a fallback).
        let rrm_wrong = localize_with_ranges(&store, &rcpi_wrong, &[], now)
            .expect("wrong RRM fix");
        let fused_range = localize_with_ranges(&store, &rcpi_wrong, &ranges_truth, now)
            .expect("fused RRM + range fix");
        assert!(
            distance_to(&fused_range, truth.0, truth.1)
                < distance_to(&rrm_wrong, truth.0, truth.1),
            "ranges must pull the RRM-only fix toward the range position: fused={fused_range:?} rrm={rrm_wrong:?}"
        );
    }
}

#[cfg(test)]
mod range_tests {
    use super::*;

    #[test]
    fn rssi_range_matches_log_distance_model() {
        // EIRP 23 dBm, RSSI -47 dBm, 2.4 GHz PL(1m)=40 dB: loss 70 dB.
        let d = rssi_range_m(-47.0, 23.0, 40.0).unwrap();
        assert!((d - 10.0).abs() < 0.01, "{d}");
        // Strong signal close to the AP clamps to the minimum range.
        let d = rssi_range_m(-15.0, 23.0, 40.0).unwrap();
        assert!((0.5..1.0).contains(&d), "{d}");
        assert!(rssi_range_m(30.0, 23.0, 40.0).is_none());
    }

    #[test]
    fn rssi_outer_radius_has_floor_and_cap() {
        crate::assert_f64_eq!(rssi_outer_radius_m(0.5), 2.0);
        let r = rssi_outer_radius_m(10.0);
        assert!((15.0..16.0).contains(&r), "{r}");
        crate::assert_f64_eq!(rssi_outer_radius_m(100.0), 40.0);
    }
}
