//! Sandboxed floorplan import bridge and canonical import model.
//!
//! The controller never parses untrusted PDF/DXF/DWG/IFC files in-process.
//! It writes the upload to a private temp directory, runs the separate
//! `wavetail-floorplan-worker` process with resource limits/no-new-privs (and
//! drops to nobody when running as root), then validates the worker's
//! canonical model and sanitized SVG before returning it.

use crate::rf::{Floorplan, Point2, Wall};
use crate::{StateKey, StateStore};
use serde::{Deserialize, Serialize};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

pub const MAX_IMPORT_BYTES: usize = 48 * 1024 * 1024;
pub const MAX_MODEL_BYTES: usize = 32 * 1024 * 1024;
const WORKER_TIMEOUT: Duration = Duration::from_secs(45);

#[derive(Debug, Clone, Deserialize)]
pub struct ImportRequest {
    #[serde(default)]
    pub format: Option<String>,
    #[serde(default)]
    pub filename: Option<String>,
    #[serde(default)]
    pub data: Option<String>,
    #[serde(default)]
    pub data_base64: Option<String>,
    #[serde(default)]
    pub options: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ImportSource {
    #[serde(default)]
    pub format: String,
    #[serde(default)]
    pub filename: String,
    #[serde(default)]
    pub sha256: String,
    #[serde(default)]
    pub parser: String,
    #[serde(default)]
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImportedWall {
    pub id: String,
    pub start: Point2,
    pub end: Point2,
    #[serde(default)]
    pub profile: Option<String>,
    #[serde(default)]
    pub attenuation_db: Option<f64>,
    #[serde(default)]
    pub material_hint: Option<String>,
    #[serde(default)]
    pub thickness_m: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ImportedOpening {
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub wall_id: Option<String>,
    #[serde(default)]
    pub width_m: Option<f64>,
    #[serde(default)]
    pub position_m: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ImportedRoom {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub polygon: Vec<Point2>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImportedFloor {
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub elevation_m: f64,
    pub width_m: f64,
    pub height_m: f64,
    #[serde(default)]
    pub scale_m_per_unit: f64,
    #[serde(default)]
    pub scale_source: String,
    #[serde(default)]
    pub scale_confidence: f64,
    #[serde(default)]
    pub walls: Vec<ImportedWall>,
    #[serde(default)]
    pub openings: Vec<ImportedOpening>,
    #[serde(default)]
    pub rooms: Vec<ImportedRoom>,
    #[serde(default)]
    pub svg: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImportModel {
    #[serde(default)]
    pub schema_version: u32,
    #[serde(default)]
    pub source: ImportSource,
    #[serde(default)]
    pub floors: Vec<ImportedFloor>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImportResult {
    pub ok: bool,
    pub asset_sha256: String,
    pub source: ImportSource,
    pub floors: Vec<ImportedFloor>,
    pub warnings: Vec<String>,
    /// Round-trip convenience: a result feeds straight back into
    /// `/floorplans/import/apply` as an `ImportModel`, which validates
    /// `schema_version == 1`.
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
}

fn default_schema_version() -> u32 {
    1
}

static IMPORT_SEM: std::sync::OnceLock<tokio::sync::Semaphore> = std::sync::OnceLock::new();

fn worker_command() -> Result<(String, Vec<String>), String> {
    if let Ok(script) = std::env::var("WAVETAIL_FLOORPLAN_WORKER") {
        if std::path::Path::new(&script).extension().is_some_and(|e| e.eq_ignore_ascii_case("py")) {
            let py = std::env::var("WAVETAIL_FLOORPLAN_PYTHON")
                .ok()
                .filter(|p| Path::new(p).exists())
                .or_else(|| {
                    let p = "/opt/wavetail-floorplan-venv/bin/python";
                    Path::new(p).exists().then(|| p.to_string())
                })
                .unwrap_or_else(|| "python3".to_string());
            return Ok((py, vec![script]));
        }
        return Ok((script, Vec::new()));
    }
    let installed = "/usr/local/bin/wavetail-floorplan-worker";
    if Path::new(installed).exists() {
        let py = "/opt/wavetail-floorplan-venv/bin/python";
        if Path::new(py).exists() {
            return Ok((py.to_string(), vec![installed.to_string()]));
        }
        return Ok((installed.to_string(), Vec::new()));
    }
    let dev = Path::new(env!("CARGO_MANIFEST_DIR")).join("worker/floorplan_worker.py");
    if dev.exists() {
        let py = "/opt/wavetail-floorplan-venv/bin/python";
        let py = if Path::new(py).exists() { py.to_string() } else { "python3".to_string() };
        return Ok((py, vec![dev.to_string_lossy().to_string()]));
    }
    Err("floorplan worker not installed".into())
}

fn secure_dir(path: &Path, mode: u32) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        match std::fs::symlink_metadata(path) {
            Ok(md) => {
                if md.file_type().is_symlink() || !md.is_dir() { return Err(format!("unsafe directory {}", path.display())); }
                std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).ok();
                Ok(())
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                std::fs::DirBuilder::new().mode(mode).create(path).map_err(|e| format!("create {}: {e}", path.display()))
            }
            Err(e) => Err(format!("stat {}: {e}", path.display())),
        }
    }
    #[cfg(not(unix))]
    {
        let _ = mode;
        std::fs::create_dir_all(path).map_err(|e| format!("create {}: {e}", path.display()))
    }
}

fn asset_dir() -> Result<PathBuf, String> {
    let preferred = std::env::var("WAVETAIL_FLOORPLAN_ASSET_DIR").map_or_else(|_| PathBuf::from("/var/lib/wavetail/floorplans"), PathBuf::from);
    if secure_dir(&preferred, 0o750).is_ok() {
        return Ok(preferred);
    }
    let uid = unsafe { libc::geteuid() };
    let fallback = std::env::temp_dir().join(format!("wavetail-floorplans-{uid}"));
    secure_dir(&fallback, 0o700)?;
    Ok(fallback)
}

fn make_temp_base() -> Result<PathBuf, String> {
    use ring::rand::{SecureRandom, SystemRandom};
    let rng = SystemRandom::new();
    let mut bytes = [0u8; 8];
    rng.fill(&mut bytes).map_err(|_| "rng failed".to_string())?;
    let suffix = u64::from_le_bytes(bytes);
    let path = std::env::temp_dir().join(format!("wavetail-fp-{}-{:016x}", std::process::id(), suffix));
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        let mut db = std::fs::DirBuilder::new();
        db.mode(0o700);
        db.create(&path).map_err(|e| format!("temp dir: {e}"))?;
    }
    #[cfg(not(unix))]
    std::fs::create_dir(&path).map_err(|e| format!("temp dir: {e}"))?;
    Ok(path)
}

struct TempGuard(PathBuf);
impl Drop for TempGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn create_dir_secure(path: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        let mut db = std::fs::DirBuilder::new();
        db.mode(0o700);
        db.create(path).map_err(|e| format!("temp dir: {e}"))
    }
    #[cfg(not(unix))]
    std::fs::create_dir(path).map_err(|e| format!("temp dir: {e}"))
}

fn write_new_file(path: &Path, data: &[u8]) -> Result<(), String> {
    use std::io::Write;
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600)
            .open(path).map_err(|e| format!("create {}: {e}", path.display()))?;
        f.write_all(data).map_err(|e| format!("write {}: {e}", path.display()))
    }
    #[cfg(not(unix))]
    {
        let mut f = std::fs::OpenOptions::new().write(true).create_new(true)
            .open(path).map_err(|e| format!("create {}: {e}", path.display()))?;
        f.write_all(data).map_err(|e| format!("write {}: {e}", path.display()))
    }
}

fn ext_for(format: &str, filename: &str) -> String {
    let ext = Path::new(filename).extension().and_then(|s| s.to_str()).unwrap_or("").to_ascii_lowercase();
    if ext.len() <= 8 && ext.chars().all(|c| c.is_ascii_alphanumeric()) {
        return ext;
    }
    match format {
        "pdf" => "pdf".into(), "dxf" => "dxf".into(), "dwg" => "dwg".into(),
        "ifc" => "ifc".into(), "svg" => "svg".into(), "raster" => "img".into(),
        _ => "bin".into(),
    }
}

/// # Errors
///
/// Returns an error when the operation fails or input is invalid.
pub fn decode_b64(input: &str) -> Result<Vec<u8>, String> {
    let bytes: Vec<u8> = input.bytes().filter(|sextet_b| !sextet_b.is_ascii_whitespace()).collect();
    let mut out = Vec::with_capacity(bytes.len() * 3 / 4);
    let val = |byte: u8| -> Option<u8> {
        match byte {
            b'A'..=b'Z' => Some(byte - b'A'),
            b'a'..=b'z' => Some(byte - b'a' + 26),
            b'0'..=b'9' => Some(byte - b'0' + 52),
            b'+' | b'-' => Some(62),
            b'/' | b'_' => Some(63),
            _ => None,
        }
    };
    let mut idx = 0usize;
    while idx < bytes.len() {
        if bytes[idx] == b'=' { break; }
        let sextet_a = val(bytes[idx]).ok_or("invalid base64")?;
        let sextet_b = if idx + 1 < bytes.len() && bytes[idx + 1] != b'=' { val(bytes[idx + 1]).ok_or("invalid base64")? } else { 0 };
        let sextet_c = if idx + 2 < bytes.len() && bytes[idx + 2] != b'=' { val(bytes[idx + 2]).ok_or("invalid base64")? } else { 0 };
        let sextet_d = if idx + 3 < bytes.len() && bytes[idx + 3] != b'=' { val(bytes[idx + 3]).ok_or("invalid base64")? } else { 0 };
        let group = (u32::from(sextet_a) << 18) | (u32::from(sextet_b) << 12) | (u32::from(sextet_c) << 6) | u32::from(sextet_d);
        out.push((group >> 16) as u8);
        if idx + 2 < bytes.len() && bytes[idx + 2] != b'=' { out.push((group >> 8) as u8); }
        if idx + 3 < bytes.len() && bytes[idx + 3] != b'=' { out.push(group as u8); }
        idx += 4;
    }
    Ok(out)
}

/// Reject active/external content in imported SVG before it can reach the UI.
/// # Errors
///
/// Returns an error when the operation fails or input is invalid.
pub fn sanitize_svg(svg: &str) -> Result<String, String> {
    if svg.len() > 8 * 1024 * 1024 { return Err("SVG too large".into()); }
    let lower = svg.to_ascii_lowercase();
    if !lower.trim_start().starts_with("<svg") { return Err("not an SVG document".into()); }
    let lower_no_space: String = lower.chars().filter(|c| !c.is_whitespace()).collect();
    for bad in ["<script", ":script", "<foreignobject", ":foreignobject", "<iframe", "<object", "<embed", "<style", "<animate", "<set", "<!doctype", "<!entity", "javascript:", "data:text/html", "style=", "@import", "url("] {
        if lower_no_space.contains(bad) { return Err(format!("unsafe SVG content: {bad}")); }
    }
    // Event handlers and external references (allow embedded PNG/JPEG data and #fragment).
    let bytes = svg.as_bytes();
    let mut i = 0usize;
    while i + 3 < bytes.len() {
        if (bytes[i] == b'o' || bytes[i] == b'O') && (bytes[i + 1] == b'n' || bytes[i + 1] == b'N') {
            let mut j = i + 2;
            while j < bytes.len() && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_') { j += 1; }
            let mut k = j;
            while k < bytes.len() && bytes[k].is_ascii_whitespace() { k += 1; }
            if j > i + 2 && k < bytes.len() && bytes[k] == b'=' {
                let before = if i == 0 { b' ' } else { bytes[i - 1] };
                if before.is_ascii_whitespace() || before == b'<' || before == b'/' {
                    return Err("SVG event handler attribute rejected".into());
                }
            }
        }
        i += 1;
    }
    let mut rest = lower_no_space.as_str();
    while let Some(pos) = rest.find("href=") {
        let tail = &rest[pos + 5..];
        let val = tail.trim_start_matches(['"', '\'']);
        if !(val.starts_with("data:image/png;base64,") || val.starts_with("data:image/jpeg;base64,") || val.starts_with('#')) {
            return Err("external SVG reference rejected".into());
        }
        rest = &tail[1.min(tail.len())..];
    }
    Ok(svg.to_string())
}

/// Extract a same-origin image representation from a stored floorplan SVG:
/// raster imports embed a PNG/JPEG data URI, which we expose as raw image
/// bytes so the strict `img-src 'self'` CSP can load it from our own origin.
#[must_use] pub fn svg_background(svg: &str) -> Option<(&'static str, Vec<u8>)> {
    for (prefix, mime) in [
        ("data:image/png;base64,", "image/png"),
        ("data:image/jpeg;base64,", "image/jpeg"),
    ] {
        if let Some(pos) = svg.find(prefix) {
            let tail = &svg[pos + prefix.len()..];
            let end = tail.find(|c: char| c == '"' || c == '\'' || c.is_whitespace()).unwrap_or(tail.len());
            if let Ok(bytes) = decode_b64(&tail[..end]) {
                return Some((mime, bytes));
            }
        }
    }
    if svg.trim_start().starts_with("<svg") {
        if let Ok(safe) = sanitize_svg(svg) {
            return Some(("image/svg+xml", safe.into_bytes()));
        }
    }
    None
}

/// Store a sanitized SVG background in the content-addressed asset directory
/// and return its file name for the fleet config reference.
/// # Errors
///
/// Returns an error when the operation fails or input is invalid.
pub fn save_svg_background(svg: &str) -> Result<String, String> {
    let safe = sanitize_svg(svg)?;
    let digest = ring::digest::digest(&ring::digest::SHA256, safe.as_bytes());
    let sha = crate::dp_protocol::hex_encode(digest.as_ref());
    let name = format!("{sha}.svg");
    let dir = asset_dir()?;
    let path = dir.join(&name);
    match std::fs::symlink_metadata(&path) {
        Ok(md) if md.file_type().is_symlink() || !md.is_file() => {
            return Err("unsafe floorplan asset path".into());
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            write_new_file(&path, safe.as_bytes())?;
        }
        Err(e) => return Err(format!("stat floorplan background: {e}")),
    }
    Ok(name)
}

/// Read a previously stored SVG background by its content-addressed file name.
#[must_use]
pub fn read_svg_background(name: &str) -> Option<String> {
    if !valid_name(name) || !std::path::Path::new(name)
        .extension().is_some_and(|ext| ext.eq_ignore_ascii_case("svg")) { return None; }
    let dir = asset_dir().ok()?;
    let path = dir.join(name);
    let md = std::fs::symlink_metadata(&path).ok()?;
    if md.file_type().is_symlink() || !md.is_file() { return None; }
    let svg = std::fs::read_to_string(path).ok()?;
    sanitize_svg(&svg).ok()
}

fn asset_state_key(name: &str) -> StateKey {
    StateKey::UserField {
        client: format!("floorplan_asset:{name}"),
        field: "svg".into(),
    }
}

/// Replicate a content-addressed floorplan background through the shared
/// state store so every controller can load it, not only the one that wrote
/// the local asset file.
pub fn register_svg_background(store: &StateStore, name: &str, svg: &str) {
    if !valid_name(name) { return; }
    if let Ok(safe) = sanitize_svg(svg) {
        store.set_local(asset_state_key(name), serde_json::Value::String(safe), None);
    }
}

/// Store a sanitized SVG background locally and register it for replication.
/// # Errors
///
/// Returns an error when the operation fails or input is invalid.
pub fn save_svg_background_with_store(store: &StateStore, svg: &str) -> Result<String, String> {
    let safe = sanitize_svg(svg)?;
    let name = save_svg_background(&safe)?;
    register_svg_background(store, &name, &safe);
    Ok(name)
}

/// Read a floorplan background from the local asset directory, falling back
/// to the replicated state record on peer controllers.
#[must_use]
pub fn read_svg_background_with_store(store: &StateStore, name: &str, at_ms: u64) -> Option<String> {
    read_svg_background(name).or_else(|| {
        store
            .get(&asset_state_key(name), at_ms)
            .and_then(|v| v.as_str().map(str::to_string))
            .and_then(|s| sanitize_svg(&s).ok())
    })
}

/// Fill `image_svg` for a config floorplan whose background asset is not on
/// this controller's local disk but is present in replicated state.
pub fn hydrate_floorplan_background(store: &StateStore, fp: &mut Floorplan, at_ms: u64) {
    if fp.image_svg.is_some() {
        return;
    }
    let Some(name) = fp.background.as_deref() else { return; };
    fp.image_svg = read_svg_background_with_store(store, name, at_ms);
}

fn valid_name(s: &str) -> bool {
    !s.is_empty() && s.len() <= 80 && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
}

/// # Errors
///
/// Returns an error when the operation fails or input is invalid.
pub fn validate_model(m: &mut ImportModel) -> Result<(), String> {
    if m.schema_version != 1 { return Err(format!("unsupported floorplan model schema {}", m.schema_version)); }
    if m.floors.is_empty() { return Err("worker returned no floors".into()); }
    if m.floors.len() > 64 { return Err("too many floors".into()); }
    for f in &mut m.floors {
        f.id = f.id.chars().map(|c| if c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.') { c } else { '_' }).collect();
        if !valid_name(&f.id) { return Err("invalid floor id".into()); }
        if !(f.width_m.is_finite() && f.width_m > 0.0 && f.width_m <= 10_000.0) { return Err("floor width out of range".into()); }
        if !(f.height_m.is_finite() && f.height_m > 0.0 && f.height_m <= 10_000.0) { return Err("floor height out of range".into()); }
        if !f.elevation_m.is_finite() { return Err("invalid floor elevation".into()); }
        if f.walls.len() > 2000 { return Err("too many walls".into()); }
        for w in &mut f.walls {
            if !valid_name(&w.id) { return Err("invalid wall id".into()); }
            for p in [w.start, w.end] {
                if !(p.x.is_finite() && p.y.is_finite()) { return Err("invalid wall coordinates".into()); }
            }
            if let Some(db) = w.attenuation_db {
                if !(db.is_finite() && (0.0..=200.0).contains(&db)) { return Err("wall attenuation out of range".into()); }
            }
        }
        f.svg = sanitize_svg(&f.svg)?;
    }
    Ok(())
}

fn run_worker_process(input: &Path, out_dir: &Path, format: &str, filename: &str, options: &str, uid: Option<u32>) -> Result<String, String> {
    let (prog, mut args) = worker_command()?;
    args.extend(["--input".into(), input.to_string_lossy().to_string(),
                 "--output-dir".into(), out_dir.to_string_lossy().to_string(),
                 "--format".into(), format.to_string(),
                 "--filename".into(), filename.to_string(),
                 "--options".into(), options.to_string()]);
    let mut cmd = Command::new(&prog);
    cmd.args(&args)
        .env_clear()
        .env("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")
        .env("HOME", out_dir)
        .env("TMPDIR", out_dir)
        .env("PYTHONNOUSERSITE", "1")
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(unix)]
    unsafe {
        use std::os::unix::process::CommandExt;
        cmd.pre_exec(move || {
            libc::umask(0o077);
            let setlim = |res: libc::__rlimit_resource_t, val: u64| -> std::io::Result<()> {
                let lim = libc::rlimit { rlim_cur: val, rlim_max: val };
                if libc::setrlimit(res, &lim) == 0 { Ok(()) } else { Err(std::io::Error::last_os_error()) }
            };
            setlim(libc::RLIMIT_CPU, 30)?;
            setlim(libc::RLIMIT_AS, 2 * 1024 * 1024 * 1024)?;
            setlim(libc::RLIMIT_FSIZE, 64 * 1024 * 1024)?;
            setlim(libc::RLIMIT_NOFILE, 128)?;
            setlim(libc::RLIMIT_NPROC, 64)?;
            setlim(libc::RLIMIT_CORE, 0)?;
            if libc::setpgid(0, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            // Best-effort network namespace isolation: importers are local-file only.
            if libc::geteuid() == 0 {
                let _ = libc::unshare(libc::CLONE_NEWNET);
            }
            if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            if libc::geteuid() == 0 {
                if let Some(u) = uid {
                    if libc::setgroups(0, std::ptr::null()) != 0 { return Err(std::io::Error::last_os_error()); }
                    if libc::setresgid(u, u, u) != 0 { return Err(std::io::Error::last_os_error()); }
                    if libc::setresuid(u, u, u) != 0 { return Err(std::io::Error::last_os_error()); }
                }
            }
            Ok(())
        });
    }
    let mut child = cmd.spawn().map_err(|e| format!("spawn floorplan worker: {e}"))?;
    let pid = child.id() as i32;
    let stdout = child.stdout.take().unwrap();
    let stderr = child.stderr.take().unwrap();
    let out_t = std::thread::spawn(move || {
        let mut s = String::new();
        let _ = stdout.take(1024 * 1024).read_to_string(&mut s);
        s
    });
    let err_t = std::thread::spawn(move || {
        let mut s = String::new();
        let _ = stderr.take(1024 * 1024).read_to_string(&mut s);
        s
    });
    let start = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if start.elapsed() > WORKER_TIMEOUT {
                    #[cfg(unix)] unsafe { libc::kill(-pid, libc::SIGKILL); }
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err("floorplan worker timed out".into());
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(e) => {
                #[cfg(unix)] unsafe { libc::kill(-pid, libc::SIGKILL); }
                let _ = child.kill();
                return Err(format!("floorplan worker wait: {e}"));
            }
        }
    };
    let out = out_t.join().unwrap_or_default();
    let err = err_t.join().unwrap_or_default();
    if !status.success() {
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(out.trim()) {
            if let Some(e) = v.get("error").and_then(|x| x.as_str()) {
                return Err(e.to_string());
            }
        }
        let msg = if err.trim().is_empty() { out.trim().to_string() } else { err.trim().to_string() };
        return Err(format!("floorplan worker failed: {msg}"));
    }
    Ok(out)
}

/// Run an import request through the sandboxed worker.
/// # Errors
///
/// Returns an error when the operation fails or input is invalid.
pub async fn import_request(body: &[u8]) -> Result<ImportResult, String> {
    let req: ImportRequest = serde_json::from_slice(body).map_err(|e| format!("invalid import request: {e}"))?;
    let _permit = IMPORT_SEM.get_or_init(|| tokio::sync::Semaphore::new(2))
        .acquire().await.map_err(|_| "import queue closed".to_string())?;
    tokio::task::spawn_blocking(move || import_request_blocking(req))
        .await
        .map_err(|e| format!("import worker join: {e}"))?
}

fn prune_assets(dir: &Path, keep: &Path) {
    let Ok(entries) = std::fs::read_dir(dir) else { return };
    let mut files: Vec<(std::time::SystemTime, u64, PathBuf)> = Vec::new();
    for e in entries.flatten() {
        let p = e.path();
        if p == keep { continue; }
        let Ok(md) = std::fs::symlink_metadata(&p) else { continue };
        if md.file_type().is_symlink() || !md.is_file() { continue; }
        let t = md.modified().unwrap_or(std::time::UNIX_EPOCH);
        files.push((t, md.len(), p));
    }
    files.sort_by_key(|(t, _, _)| *t);
    let mut total: u64 = files.iter().map(|(_, n, _)| *n).sum();
    let mut count = files.len();
    for (_, n, p) in files {
        if count <= 256 && total <= 512 * 1024 * 1024 { break; }
        if std::fs::remove_file(&p).is_ok() {
            count = count.saturating_sub(1);
            total = total.saturating_sub(n);
        }
    }
}

fn import_request_blocking(req: ImportRequest) -> Result<ImportResult, String> {
    let filename = req.filename.unwrap_or_else(|| "upload.bin".into());
    let format = req.format.unwrap_or_else(|| {
        Path::new(&filename).extension().and_then(|e| e.to_str()).unwrap_or("").to_ascii_lowercase()
    });
    let data = if let Some(b64) = req.data_base64 {
        decode_b64(&b64)?
    } else if let Some(text) = req.data {
        text.into_bytes()
    } else {
        return Err("import requires data or data_base64".into());
    };
    if data.is_empty() { return Err("empty upload".into()); }
    if data.len() > MAX_IMPORT_BYTES { return Err("upload too large".into()); }
    let sha = {
        // reuse ring sha256 (already a dependency)
        let d = ring::digest::digest(&ring::digest::SHA256, &data);
        crate::dp_protocol::hex_encode(d.as_ref())
    };
    let assets = asset_dir()?;
    let asset_path = assets.join(format!("{sha}.{}", ext_for(&format, &filename)));
    let mut asset_created = false;
    match std::fs::symlink_metadata(&asset_path) {
        Ok(md) if md.file_type().is_symlink() || !md.is_file() => {
            return Err("unsafe floorplan asset path".into());
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            write_new_file(&asset_path, &data)?;
            asset_created = true;
        }
        Err(e) => return Err(format!("stat asset: {e}")),
    }
    let base = make_temp_base()?;
    let _guard = TempGuard(base.clone());
    let in_dir = base.join("in");
    let out_dir = base.join("out");
    create_dir_secure(&in_dir)?;
    create_dir_secure(&out_dir)?;
    let input_path = in_dir.join("input.bin");
    write_new_file(&input_path, &data)?;
    #[cfg(unix)]
    {
        if unsafe { libc::geteuid() } == 0 {
            let n = 65534u32;
            for p in [&base, &in_dir, &out_dir, &input_path] {
                if let Err(e) = std::os::unix::fs::chown(p, Some(n), Some(n)) {
                    return Err(format!("chown {} failed: {e}", p.display()));
                }
            }
        }
    }
    let opts = req.options.unwrap_or_else(|| serde_json::json!({}));
    let opts_s = serde_json::to_string(&opts).unwrap_or_else(|_| "{}".into());
    let uid = if unsafe { libc::geteuid() } == 0 { Some(65534) } else { None };
    let result = (|| -> Result<ImportResult, String> {
        run_worker_process(&input_path, &out_dir, &format, &filename, &opts_s, uid)?;
        let model_path = out_dir.join("model.json");
        let meta = std::fs::symlink_metadata(&model_path).map_err(|e| format!("worker model missing: {e}"))?;
        if meta.file_type().is_symlink() || !meta.is_file() { return Err("worker model is not a regular file".into()); }
        if meta.len() as usize > MAX_MODEL_BYTES { return Err("worker model too large".into()); }
        let text = std::fs::read_to_string(&model_path).map_err(|e| format!("read worker model: {e}"))?;
        let mut model: ImportModel = serde_json::from_str(&text).map_err(|e| format!("parse worker model: {e}"))?;
        validate_model(&mut model)?;
        Ok(ImportResult {
            ok: true, asset_sha256: sha.clone(), source: model.source.clone(),
            floors: model.floors, warnings: model.source.warnings.clone(),
            schema_version: 1,
        })
    })();
    if result.is_err() && asset_created {
        let _ = std::fs::remove_file(&asset_path);
    } else if result.is_ok() {
        prune_assets(&assets, &asset_path);
    }
    result
}

fn profile_for_hint(hint: Option<&str>) -> Option<String> {
    let h = hint?.to_ascii_lowercase();
    if h.contains("concrete") || h.contains("beton") { Some("concrete".into()) }
    else if h.contains("brick") { Some("brick".into()) }
    else if h.contains("glass") { Some("glass".into()) }
    else if h.contains("metal") || h.contains("steel") { Some("metalstud_rockwool_gypsum".into()) }
    else if h.contains("wood") || h.contains("gypsum") || h.contains("drywall") { Some("wood_gypsum".into()) }
    else { None }
}

/// Convert a validated import model into ordinary floorplan records and save
/// them through the supplied state setter.
/// # Errors
///
/// Returns an error when the operation fails or input is invalid.
pub fn floorplans_from_model(model: &ImportModel) -> Result<Vec<Floorplan>, String> {
    let mut validated = model.clone();
    validate_model(&mut validated)?;
    let model = &validated;
    let mut out = Vec::new();
    for f in &model.floors {
        let svg = sanitize_svg(&f.svg)?;
        let walls: Vec<Wall> = f.walls.iter().map(|w| Wall {
            id: w.id.clone(),
            start: w.start,
            end: w.end,
            profile: w.profile.clone().or_else(|| profile_for_hint(w.material_hint.as_deref())),
            attenuation_db: w.attenuation_db,
        }).collect();
        let fp = Floorplan {
            floor: f.id.clone(), site: String::new(), holes: vec![],
            name: if f.name.is_empty() { f.id.clone() } else { f.name.clone() },
            width_m: f.width_m,
            height_m: f.height_m,
            background: Some(save_svg_background(&svg)?),
            image_svg: Some(svg),
            walls,
            ap_placements: Vec::new(),
            areas: Vec::new(),
            default_wall_profile: Some("wood_gypsum".into()),
            default_wall_attenuation_db: 6.0,
            floor_attenuation_db: 12.0,
        };
        fp.validate()?;
        out.push(fp);
    }
    Ok(out)
}

/// # Errors
///
/// Returns an error when the operation fails or input is invalid.
pub fn save_model(store: &StateStore, model: &ImportModel, site: &str) -> Result<Vec<Floorplan>, String> {
    let floors = floorplans_from_model(model)?;
    let existing_floors = crate::rf::load_floorplans(store, crate::now_ms());
    for fp in &floors {
        let mut fp = fp.clone();
        if fp.site.is_empty() { fp.site = site.to_string(); }
        if let Some(existing) = existing_floors.iter().find(|x| x.floor == fp.floor) {
            fp.ap_placements = existing.ap_placements.clone();
        }
        if let (Some(name), Some(svg)) = (fp.background.as_deref(), fp.image_svg.as_deref()) {
            register_svg_background(store, name, svg);
        }
        crate::rf::save_floorplan(store, &fp)?;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_roundtrip_and_svg_sanitization() {
        assert_eq!(decode_b64("aGVsbG8=").unwrap(), b"hello");
        assert_eq!(decode_b64("aGVsbG8").unwrap(), b"hello");
        let ok = sanitize_svg("<svg xmlns='http://www.w3.org/2000/svg'><image href='data:image/png;base64,AA=='/></svg>").unwrap();
        assert!(ok.contains("<svg"));
        let (mime, bytes) = svg_background("<svg xmlns='http://www.w3.org/2000/svg'><image href='data:image/png;base64,aGVsbG8='/></svg>").unwrap();
        assert_eq!(mime, "image/png");
        assert_eq!(bytes, b"hello");
        assert_eq!(svg_background("<svg xmlns='http://www.w3.org/2000/svg'/>").unwrap().0, "image/svg+xml");
        for bad in [
            "<svg><script>alert(1)</script></svg>",
            "<svg><rect onload='x' width='1'/></svg>",
            "<svg><image href='https://evil/x.png'/></svg>",
            "<svg><foreignObject/></svg>",
            "<svg onload = 'x'></svg>",
            "<svg><svg:script>x</svg:script></svg>",
            "<svg><rect style='fill:red'/></svg>",
        ] {
            assert!(sanitize_svg(bad).is_err(), "should reject {bad}");
        }
    }

    #[test]
    fn background_asset_replicates_via_state_when_local_file_is_missing() {
        let store = StateStore::new("peer");
        let svg = "<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 10 5'><path d='M0 0 L10 5'/></svg>";
        let name = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef.svg";
        register_svg_background(&store, name, svg);
        assert_eq!(
            read_svg_background_with_store(&store, name, crate::now_ms()).as_deref(),
            Some(svg)
        );
        let mut fp = Floorplan {
            floor: "0".into(), site: "lab".into(), holes: vec![], name: "Ground".into(),
            width_m: 10.0, height_m: 5.0, image_svg: None, background: Some(name.into()),
            walls: Vec::new(), ap_placements: Vec::new(), areas: Vec::new(),
            default_wall_profile: None, default_wall_attenuation_db: 6.0,
            floor_attenuation_db: 12.0,
        };
        hydrate_floorplan_background(&store, &mut fp, crate::now_ms());
        assert_eq!(fp.image_svg.as_deref(), Some(svg));
    }

    #[test]
    fn model_validation_and_floorplan_mapping() {
        let mut model = ImportModel {
            schema_version: 1,
            source: ImportSource { format: "dxf".into(), filename: "a.dxf".into(), sha256: "x".into(), parser: "test".into(), warnings: vec!["w".into()] },
            floors: vec![ImportedFloor {
                id: "1".into(), name: "Ground".into(), elevation_m: 0.0, width_m: 10.0, height_m: 8.0,
                scale_m_per_unit: 1.0, scale_source: "dxf_units".into(), scale_confidence: 0.9,
                walls: vec![ImportedWall { id: "w1".into(), start: Point2 { x: 0.0, y: 0.0 }, end: Point2 { x: 10.0, y: 0.0 }, profile: None, attenuation_db: None, material_hint: Some("concrete".into()), thickness_m: Some(0.2) }],
                openings: vec![], rooms: vec![],
                svg: "<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 10 8'><line x1='0' y1='0' x2='10' y2='0'/></svg>".into(),
            }],
        };
        validate_model(&mut model).unwrap();
        let fps = floorplans_from_model(&model).unwrap();
        assert_eq!(fps.len(), 1);
        assert_eq!(fps[0].walls[0].profile.as_deref(), Some("concrete"));
        assert!(fps[0].image_svg.as_ref().unwrap().contains("<svg"));
    }
}
