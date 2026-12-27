//! Client localization from 802.11k beacon reports.
//!
//! Clients report beacons they hear (RCPI per neighbor BSS, beacon-table
//! measurement — no off-channel tuning). The controller maps each reported
//! BSSID to its floorplan placement and EIRP and laterates the client
//! position with an indoor path-loss model (n=3.0 exponent).
//!
//! RCPI → dBm per IEEE 802.11: Level(dBm) = RCPI/2 − 110.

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

pub fn rcpi_to_dbm(rcpi: u32) -> f64 {
    rcpi.min(220) as f64 / 2.0 - 110.0
}

/// Estimate distance from an RSSI reading with the same log-distance model
/// used by lateration. `pl_1m_db` is the 1 m path loss for the band
/// (~40 dB at 2.4 GHz, ~46 dB at 5 GHz, ~48 dB at 6 GHz).
pub fn rssi_range_m(rssi_dbm: f64, eirp_dbm: f64, pl_1m_db: f64) -> Option<f64> {
    let loss = eirp_dbm - rssi_dbm;
    if !(loss.is_finite() && loss > 0.0) {
        return None;
    }
    Some(
        10f64
            .powf((loss - pl_1m_db) / (10.0 * PATH_LOSS_EXPONENT))
            .clamp(0.5, 150.0),
    )
}

/// Outer radius covering the ±shadowing range around an RSSI distance
/// estimate, floored at 2 m and capped at 40 m like the lateration fix.
pub fn rssi_outer_radius_m(distance_m: f64) -> f64 {
    let factor = 10f64.powf(SHADOWING_DB / (10.0 * PATH_LOSS_EXPONENT));
    (distance_m * factor).clamp(2.0, 40.0)
}

/// One anchor observation: reporter BSS + the client's RCPI for it.
#[derive(Debug, Clone)]
pub struct Observation {
    pub bssid: String,
    pub rcpi: u32,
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
/// (floor, x, y, eirp_dbm). Needs >= 2 anchors for a fix; the radius
/// reflects residual fit (>= 3) or a distance-based heuristic (2).
pub fn laterate(
    obs: &[Observation],
    anchors: &HashMap<String, (String, f64, f64, f64)>,
) -> Option<Fix> {
    let mut pts: Vec<(f64, f64, f64, String)> = Vec::new(); // x, y, dist, bssid
    let mut floors: HashMap<&str, f64> = HashMap::new(); // floor -> weight
    for o in obs {
        let Some((floor, ax, ay, eirp)) = anchors.get(&o.bssid.to_ascii_lowercase()) else {
            continue;
        };
        if o.rcpi == 0 {
            continue;
        }
        let rx = rcpi_to_dbm(o.rcpi);
        let loss = eirp - rx; // total path loss dB
        if loss <= 0.0 {
            continue;
        }
        let d = 10f64.powf((loss - PL_1M_DB) / (10.0 * PATH_LOSS_EXPONENT))
            .clamp(0.5, 150.0);
        *floors.entry(floor.as_str()).or_default() += 1.0 / (d * d);
        pts.push((*ax, *ay, d, o.bssid.clone()));
    }
    if pts.len() < 2 {
        return None;
    }
    // Linearized lateration: subtract the reference (strongest) circle
    // equation from the others → linear system A·p = b, least squares.
    pts.sort_by(|a, b| a.2.partial_cmp(&b.2).unwrap_or(std::cmp::Ordering::Equal));
    let (rx0, ry0, d0, _) = pts[0];
    let (mut a11, mut a12, mut a22) = (0.0, 0.0, 0.0);
    let (mut b1, mut b2) = (0.0, 0.0);
    for p in pts.iter().skip(1) {
        // p² - r² = 2(p-r)·x + |r|²... standard difference form:
        // 2(xr-xi)·x + 2(yr-yi)·y = dr² - di² + |p_i|² - |p_r|²
        let ax = 2.0 * (rx0 - p.0);
        let ay = 2.0 * (ry0 - p.1);
        let b = d0 * d0 - p.2 * p.2
            + (p.0 * p.0 + p.1 * p.1)
            - (rx0 * rx0 + ry0 * ry0);
        let w = 1.0 / (p.2 * p.2);
        a11 += ax * ax * w;
        a12 += ax * ay * w;
        a22 += ay * ay * w;
        b1 += ax * b * w;
        b2 += ay * b * w;
    }
    let det = a11 * a22 - a12 * a12;
    let (mut x, mut y) = if det.abs() > 1e-9 {
        ((a22 * b1 - a12 * b2) / det, (a11 * b2 - a12 * b1) / det)
    } else {
        // Degenerate (collinear anchors): weighted centroid fallback.
        let wsum: f64 = pts.iter().map(|p| 1.0 / (p.2 * p.2)).sum();
        (
            pts.iter().map(|p| p.0 / (p.2 * p.2)).sum::<f64>() / wsum,
            pts.iter().map(|p| p.1 / (p.2 * p.2)).sum::<f64>() / wsum,
        )
    };
    // Gauss-Newton refinement on the range residuals.
    for _ in 0..8 {
        let (mut gx, mut gy) = (0.0, 0.0);
        let (mut aa, mut ab, mut bb) = (0.0, 0.0, 0.0);
        for p in &pts {
            let dx = x - p.0;
            let dy = y - p.1;
            let d = (dx * dx + dy * dy).sqrt().max(1e-3);
            let w = 1.0 / (p.2 * p.2);
            let jx = dx / d;
            let jy = dy / d;
            aa += jx * jx * w;
            ab += jx * jy * w;
            bb += jy * jy * w;
            let r = d - p.2;
            gx += jx * w * r;
            gy += jy * w * r;
        }
        let det = aa * bb - ab * ab;
        if det.abs() < 1e-12 {
            break;
        }
        x -= (bb * gx - ab * gy) / det;
        y -= (aa * gy - ab * gx) / det;
    }
    // Residual RMS → base certainty radius; with 2 anchors the solution is
    // weakly constrained along the connector axis, so widen it.
    let rms = (pts
        .iter()
        .map(|p| {
            let d = ((x - p.0).powi(2) + (y - p.1).powi(2)).sqrt();
            (d - p.2).powi(2)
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
    for p in &pts {
        let dx = x - p.0;
        let dy = y - p.1;
        let d = (dx * dx + dy * dy).sqrt().max(1e-3);
        let sigma = (p.2 * rel_sigma).max(1.0);
        let w = 1.0 / (sigma * sigma);
        let jx = dx / d;
        let jy = dy / d;
        hxx += jx * jx * w;
        hxy += jx * jy * w;
        hyy += jy * jy * w;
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
        .max_by(|a, b| a.1.partial_cmp(b.1).unwrap_or(std::cmp::Ordering::Equal))
        .map(|(f, _)| f.to_string())
        .unwrap_or_default();
    pts.sort_by(|a, b| a.2.partial_cmp(&b.2).unwrap_or(std::cmp::Ordering::Equal));
    Some(Fix {
        floor,
        x,
        y,
        radius_m: radius.min(40.0),
        anchors: pts.into_iter().map(|p| p.3).collect(),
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
    let cutoff = now.saturating_sub(600_000);
    map.retain(|_, v| v.get("at_ms").and_then(|v| v.as_u64()).unwrap_or(0) >= cutoff);
    let ttl = Some(now + 700_000);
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
    let cutoff = at.saturating_sub(600_000);
    obj.iter()
        .filter_map(|(bssid, e)| {
            let at_ms = e.get("at_ms").and_then(|v| v.as_u64())?;
            if at_ms < cutoff {
                return None;
            }
            Some(Observation {
                bssid: bssid.clone(),
                rcpi: e.get("rcpi").and_then(|v| v.as_u64()).unwrap_or(0) as u32,
            })
        })
        .collect()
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
        let eirp = p.tx_power_dbm.unwrap_or(20.0) + p.antenna_gain_dbi.unwrap_or(3.0);
        for b in bsses {
            out.insert(
                b.bssid.to_ascii_lowercase(),
                (floor.clone(), p.x, p.y, eirp),
            );
        }
    }
    out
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

    fn obs_for(anchors: &HashMap<String, (String, f64, f64, f64)>, x: f64, y: f64) -> Vec<Observation> {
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

    #[test]
    fn rcpi_conversion() {
        assert_eq!(rcpi_to_dbm(0), -110.0);
        assert_eq!(rcpi_to_dbm(140), -40.0);
        assert_eq!(rcpi_to_dbm(220), 0.0); // RCPI saturates at 220
        assert_eq!(rcpi_to_dbm(255), 0.0); // clamped into range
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
        assert_eq!(rssi_outer_radius_m(0.5), 2.0);
        let r = rssi_outer_radius_m(10.0);
        assert!((15.0..16.0).contains(&r), "{r}");
        assert_eq!(rssi_outer_radius_m(100.0), 40.0);
    }
}
