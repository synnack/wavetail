//! Juniper-like configuration workflow for fleet.toml.
//!
//! The active configuration is one document in the synced StateStore. There
//! are no revision/hash fields inside the config; git (optional) is the
//! commit journal/audit trail. Candidate config is local to the controller
//! where it was loaded.

use crate::fleet::{self, FleetConfig};
use crate::{now_ms, StateKey, StateStore};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const ACTIVE_CLIENT: &str = "fleet";
const ACTIVE_FIELD: &str = "active";
const CONFIRMED_FIELD: &str = "commit_confirmed";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GitMode {
    Local,
    Upstream,
}

impl GitMode {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.to_ascii_lowercase().as_str() {
            "local" | "" => Ok(Self::Local),
            "upstream" => Ok(Self::Upstream),
            other => Err(format!("unknown git mode '{other}' (expected local or upstream)")),
        }
    }
}

#[derive(Debug, Clone)]
pub struct GitConfig {
    pub dir: Option<PathBuf>,
    pub mode: GitMode,
    pub remote: Option<String>,
    pub branch: String,
    pub push: bool,
    pub poll_s: u64,
}

impl Default for GitConfig {
    fn default() -> Self {
        Self {
            dir: None,
            mode: GitMode::Local,
            remote: None,
            branch: "main".to_string(),
            push: false,
            poll_s: 30,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommitOutcome {
    pub committed: bool,
    pub pushed: bool,
    pub warning: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ConfirmedRollback {
    deadline_ms: u64,
    previous: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct TickResult {
    pub active_changed: bool,
    pub rolled_back: bool,
    pub upstream_changed: bool,
}

fn active_key() -> StateKey {
    StateKey::UserField {
        client: ACTIVE_CLIENT.to_string(),
        field: ACTIVE_FIELD.to_string(),
    }
}

fn confirmed_key() -> StateKey {
    StateKey::UserField {
        client: ACTIVE_CLIENT.to_string(),
        field: CONFIRMED_FIELD.to_string(),
    }
}

fn parse_fleet_text(text: &str) -> Result<FleetConfig, String> {
    let fleet: FleetConfig = toml::from_str(text).map_err(|e| format!("config parse: {e}"))?;
    validate_fleet(&fleet)?;
    Ok(fleet)
}

pub fn validate_fleet(fleet: &FleetConfig) -> Result<(), String> {
    if fleet.site.name.trim().is_empty() {
        return Err("site.name must not be empty".into());
    }
    if fleet.site.country.trim().is_empty() {
        return Err("site.country must not be empty".into());
    }
    let allowed_modes = ["", "local_breakout", "vxlan", "gre", "gre-plain", "ipsec", "ipsec+vxlan"];
    for (vid, vc) in &fleet.vlans {
        let id: u16 = vid.parse().map_err(|_| format!("vlan '{vid}': invalid VLAN id"))?;
        if id == 0 || id > 4094 {
            return Err(format!("vlan '{vid}': VLAN id out of range"));
        }
        if !allowed_modes.contains(&vc.tunnel_mode.as_str()) {
            return Err(format!("vlan '{vid}': unknown tunnel_mode '{}'", vc.tunnel_mode));
        }
        if vc.tunnel_mode == "vxlan" {
            let Some(vni) = vc.vni else {
                return Err(format!("vlan '{vid}': vxlan requires an explicit vni"));
            };
            if vni == 0 || vni > 0xff_ffff {
                return Err(format!("vlan '{vid}': vni {vni} out of range"));
            }
        } else if vc.vni.is_some() {
            return Err(format!("vlan '{vid}': vni is only valid for vxlan"));
        }
        if let Some(subnet) = &vc.subnet {
            let ok = subnet.split_once('/').map(|(a, p)| {
                a.parse::<std::net::Ipv4Addr>().is_ok() && p.parse::<u8>().map(|n| n <= 32).unwrap_or(false)
            }).unwrap_or(false);
            if !ok {
                return Err(format!("vlan '{vid}': invalid subnet '{subnet}'"));
            }
        }
    }
    for (name, profile) in &fleet.profiles {
        if profile.ssid.is_empty() {
            return Err(format!("profile '{name}': ssid must not be empty"));
        }
        if profile.encryption.is_empty() {
            return Err(format!("profile '{name}': encryption must not be empty"));
        }
        if !allowed_modes.contains(&profile.tunnel_mode.as_str()) {
            return Err(format!("profile '{name}': unknown tunnel_mode '{}'", profile.tunnel_mode));
        }
        if let Some(vid) = profile.vlan {
            if !fleet.vlans.contains_key(&vid.to_string()) {
                return Err(format!("profile '{name}': unknown vlan {vid}"));
            }
        }
    }
    for (group_name, group) in &fleet.groups {
        for (band, profile_name) in [
            ("2g", group.band_2g.as_deref()),
            ("5g", group.band_5g.as_deref()),
            ("6g", group.band_6g.as_deref()),
        ] {
            if let Some(p) = profile_name {
                if !fleet.profiles.contains_key(p) {
                    return Err(format!(
                        "group '{group_name}': band_{band} references unknown profile '{p}'"
                    ));
                }
            }
        }
        for (band, list) in [
            ("2g", &group.profiles_2g),
            ("5g", &group.profiles_5g),
            ("6g", &group.profiles_6g),
        ] {
            for p in list {
                let Some(pc) = fleet.profiles.get(p) else {
                    return Err(format!("group '{group_name}': profiles_{band} references unknown profile '{p}'"));
                };
                if pc.vlan.is_none() {
                    return Err(format!("group '{group_name}': profile '{p}' in profiles_{band} needs vlan"));
                }
            }
        }
        for b in &group.bindings {
            if !fleet.profiles.contains_key(&b.profile) {
                return Err(format!(
                    "group '{group_name}': binding '{}' references unknown profile '{}'",
                    b.iface, b.profile
                ));
            }
        }
    }
    let mut names = HashSet::new();
    for ap in &fleet.aps {
        if ap.name.trim().is_empty() {
            return Err("AP name must not be empty".into());
        }
        if !names.insert(ap.name.clone()) {
            return Err(format!("duplicate AP name '{}'", ap.name));
        }
        for g in &ap.groups {
            if !fleet.groups.contains_key(g) {
                return Err(format!("AP '{}' references unknown group '{g}'", ap.name));
            }
        }
        for b in &ap.bindings {
            if !fleet.profiles.contains_key(&b.profile) {
                return Err(format!(
                    "AP '{}': binding '{}' references unknown profile '{}'",
                    ap.name, b.iface, b.profile
                ));
            }
        }
    }
    Ok(())
}

fn merge_toml_tables(base: &mut toml_edit::Table, overlay: &toml_edit::Table) {
    for (key, item) in overlay.iter() {
        if let (Some(base_item), Some(overlay_table)) = (base.get_mut(key), item.as_table()) {
            if let Some(base_table) = base_item.as_table_mut() {
                merge_toml_tables(base_table, overlay_table);
                continue;
            }
        }
        base.insert(key, item.clone());
    }
}

pub fn merge_config_text(base: &str, overlay: &str) -> Result<String, String> {
    let mut base_doc: toml_edit::DocumentMut =
        base.parse().map_err(|e| format!("candidate parse: {e}"))?;
    let overlay_doc: toml_edit::DocumentMut =
        overlay.parse().map_err(|e| format!("load parse: {e}"))?;
    merge_toml_tables(base_doc.as_table_mut(), overlay_doc.as_table());
    Ok(base_doc.to_string())
}

#[derive(Debug, Clone)]
enum ConfigPathSeg {
    Key(String),
    Index(usize),
}

fn parse_config_path(path: &str) -> Result<Vec<ConfigPathSeg>, String> {
    let chars: Vec<char> = path.chars().collect();
    let mut segs = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut i = 0usize;
    while i < chars.len() {
        let c = chars[i];
        if let Some(q) = quote {
            if c == q {
                quote = None;
            } else if c == '\\' && q == '"' && i + 1 < chars.len() {
                i += 1;
                cur.push(chars[i]);
            } else {
                cur.push(c);
            }
            i += 1;
            continue;
        }
        match c {
            '"' | '\'' => {
                quote = Some(c);
                i += 1;
            }
            '.' => {
                if cur.is_empty() {
                    if matches!(segs.last(), Some(ConfigPathSeg::Index(_))) {
                        i += 1;
                        continue;
                    }
                    return Err("empty path segment".into());
                }
                segs.push(ConfigPathSeg::Key(std::mem::take(&mut cur)));
                i += 1;
            }
            '[' => {
                if !cur.is_empty() {
                    segs.push(ConfigPathSeg::Key(std::mem::take(&mut cur)));
                }
                i += 1;
                let start = i;
                while i < chars.len() && chars[i] != ']' {
                    i += 1;
                }
                if i >= chars.len() {
                    return Err("unterminated '[' in path".into());
                }
                let idx_s: String = chars[start..i].iter().collect();
                let idx: usize = idx_s
                    .parse()
                    .map_err(|_| format!("invalid array index '{idx_s}'"))?;
                segs.push(ConfigPathSeg::Index(idx));
                i += 1;
            }
            _ => {
                cur.push(c);
                i += 1;
            }
        }
    }
    if quote.is_some() {
        return Err("unterminated quote in path".into());
    }
    if !cur.is_empty() {
        segs.push(ConfigPathSeg::Key(cur));
    }
    if segs.is_empty() {
        return Err("empty path".into());
    }
    Ok(segs)
}

fn parse_config_value(raw: &str) -> Result<toml_edit::Value, String> {
    let s = raw.trim();
    if let Ok(v) = s.parse::<toml_edit::Value>() {
        return Ok(v);
    }
    Ok(toml_edit::Value::from(s.to_string()))
}

fn set_path_table(
    table: &mut toml_edit::Table,
    segs: &[ConfigPathSeg],
    value: toml_edit::Value,
) -> Result<(), String> {
    let Some(first) = segs.first() else {
        return Err("empty path".into());
    };
    match first {
        ConfigPathSeg::Key(key) => {
            if segs.len() == 1 {
                if let Some(toml_edit::Item::Value(existing)) = table.get_mut(key) {
                    let decor = existing.decor().clone();
                    let mut value = value;
                    *value.decor_mut() = decor;
                    *existing = value;
                } else {
                    table.insert(key, toml_edit::Item::Value(value));
                }
                return Ok(());
            }
            if !table.contains_key(key) {
                table.insert(key, toml_edit::Item::Table(toml_edit::Table::new()));
            }
            let item = table.get_mut(key).ok_or_else(|| format!("missing path key '{key}'"))?;
            set_path_item(item, &segs[1..], value, key)
        }
        ConfigPathSeg::Index(_) => Err("array index must follow a key".into()),
    }
}

fn set_path_item(
    item: &mut toml_edit::Item,
    segs: &[ConfigPathSeg],
    value: toml_edit::Value,
    parent: &str,
) -> Result<(), String> {
    let Some(first) = segs.first() else {
        return Err(format!("cannot replace '{parent}' with a value without a key"));
    };
    match first {
        ConfigPathSeg::Key(_) => {
            if let Some(table) = item.as_table_mut() {
                set_path_table(table, segs, value)
            } else {
                Err(format!("'{parent}' is not a table"))
            }
        }
        ConfigPathSeg::Index(idx) => {
            if let Some(aot) = item.as_array_of_tables_mut() {
                if *idx > aot.len() {
                    return Err(format!(
                        "index {idx} out of range for array of tables (len {})",
                        aot.len()
                    ));
                }
                if *idx == aot.len() {
                    if segs.len() == 1 {
                        return Err("cannot set an array-of-tables entry directly".into());
                    }
                    aot.push(toml_edit::Table::new());
                }
                let table = aot
                    .get_mut(*idx)
                    .ok_or_else(|| format!("missing array-of-tables index {idx}"))?;
                if segs.len() == 1 {
                    return Err("cannot set an array-of-tables entry directly".into());
                }
                set_path_table(table, &segs[1..], value)
            } else if let Some(inline) = item.as_inline_table_mut() {
                let _ = inline;
                Err(format!("'{parent}' is an inline table, cannot index with {idx}"))
            } else {
                Err(format!("'{parent}' is not an array of tables"))
            }
        }
    }
}

pub fn set_config_path(text: &str, path: &str, raw_value: &str) -> Result<String, String> {
    let mut doc: toml_edit::DocumentMut =
        text.parse().map_err(|e| format!("candidate parse: {e}"))?;
    let segs = parse_config_path(path)?;
    let value = parse_config_value(raw_value)?;
    set_path_table(doc.as_table_mut(), &segs, value)?;
    Ok(doc.to_string())
}

fn delete_path_table(table: &mut toml_edit::Table, segs: &[ConfigPathSeg]) -> Result<(), String> {
    let Some(first) = segs.first() else {
        return Err("empty path".into());
    };
    match first {
        ConfigPathSeg::Key(key) => {
            if segs.len() == 1 {
                table
                    .remove(key)
                    .map(|_| ())
                    .ok_or_else(|| format!("path not found: '{key}'"))
            } else {
                let item = table.get_mut(key).ok_or_else(|| format!("path not found: '{key}'"))?;
                delete_path_item(item, &segs[1..], key)
            }
        }
        ConfigPathSeg::Index(_) => Err("array index must follow a key".into()),
    }
}

fn delete_path_item(
    item: &mut toml_edit::Item,
    segs: &[ConfigPathSeg],
    parent: &str,
) -> Result<(), String> {
    let Some(first) = segs.first() else {
        return Err(format!("cannot delete '{parent}' directly"));
    };
    match first {
        ConfigPathSeg::Key(_) => {
            if let Some(table) = item.as_table_mut() {
                delete_path_table(table, segs)
            } else {
                Err(format!("'{parent}' is not a table"))
            }
        }
        ConfigPathSeg::Index(idx) => {
            if let Some(aot) = item.as_array_of_tables_mut() {
                if segs.len() == 1 {
                    if *idx >= aot.len() {
                        return Err(format!("index {idx} out of range"));
                    }
                    aot.remove(*idx);
                    Ok(())
                } else {
                    let table = aot
                        .get_mut(*idx)
                        .ok_or_else(|| format!("index {idx} out of range"))?;
                    delete_path_table(table, &segs[1..])
                }
            } else {
                Err(format!("'{parent}' is not an array of tables"))
            }
        }
    }
}

pub fn delete_config_path(text: &str, path: &str) -> Result<String, String> {
    let mut doc: toml_edit::DocumentMut =
        text.parse().map_err(|e| format!("candidate parse: {e}"))?;
    let segs = parse_config_path(path)?;
    delete_path_table(doc.as_table_mut(), &segs)?;
    Ok(doc.to_string())
}

pub fn unified_diff(old: &str, new: &str) -> String {
    let old_lines: Vec<&str> = old.lines().collect();
    let new_lines: Vec<&str> = new.lines().collect();
    let n = old_lines.len();
    let m = new_lines.len();
    let mut lcs = vec![vec![0u32; m + 1]; n + 1];
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            lcs[i][j] = if old_lines[i] == new_lines[j] {
                lcs[i + 1][j + 1] + 1
            } else {
                lcs[i + 1][j].max(lcs[i][j + 1])
            };
        }
    }
    #[derive(Clone, Copy)]
    enum Op<'a> {
        Eq(&'a str),
        Del(&'a str),
        Ins(&'a str),
    }
    let mut ops: Vec<Op> = Vec::new();
    let (mut i, mut j) = (0usize, 0usize);
    while i < n && j < m {
        if old_lines[i] == new_lines[j] {
            ops.push(Op::Eq(old_lines[i]));
            i += 1;
            j += 1;
        } else if lcs[i + 1][j] >= lcs[i][j + 1] {
            ops.push(Op::Del(old_lines[i]));
            i += 1;
        } else {
            ops.push(Op::Ins(new_lines[j]));
            j += 1;
        }
    }
    while i < n {
        ops.push(Op::Del(old_lines[i]));
        i += 1;
    }
    while j < m {
        ops.push(Op::Ins(new_lines[j]));
        j += 1;
    }
    let changed: Vec<usize> = ops
        .iter()
        .enumerate()
        .filter(|(_, op)| !matches!(op, Op::Eq(_)))
        .map(|(i, _)| i)
        .collect();
    if changed.is_empty() {
        return String::new();
    }
    // Build hunks with 3 lines of context and emit only changed regions.
    let context = 3usize;
    let mut ranges: Vec<(usize, usize)> = Vec::new();
    for idx in changed {
        let start = idx.saturating_sub(context);
        let end = (idx + context + 1).min(ops.len());
        if let Some(last) = ranges.last_mut() {
            if start <= last.1 {
                last.1 = last.1.max(end);
                continue;
            }
        }
        ranges.push((start, end));
    }
    let mut old_before = vec![0usize; ops.len() + 1];
    let mut new_before = vec![0usize; ops.len() + 1];
    for (k, op) in ops.iter().enumerate() {
        old_before[k + 1] = old_before[k] + usize::from(!matches!(op, Op::Ins(_)));
        new_before[k + 1] = new_before[k] + usize::from(!matches!(op, Op::Del(_)));
    }
    let mut out = String::from("--- active\n+++ candidate\n");
    for (start, end) in ranges {
        let old_count = old_before[end] - old_before[start];
        let new_count = new_before[end] - new_before[start];
        let old_start = if old_count == 0 { old_before[start] } else { old_before[start] + 1 };
        let new_start = if new_count == 0 { new_before[start] } else { new_before[start] + 1 };
        out.push_str(&format!(
            "@@ -{old_start},{old_count} +{new_start},{new_count} @@\n"
        ));
        for op in &ops[start..end] {
            match op {
                Op::Eq(l) => {
                    out.push(' ');
                    out.push_str(l);
                    out.push('\n');
                }
                Op::Del(l) => {
                    out.push('-');
                    out.push_str(l);
                    out.push('\n');
                }
                Op::Ins(l) => {
                    out.push('+');
                    out.push_str(l);
                    out.push('\n');
                }
            }
        }
    }
    out
}

pub struct ConfigManager {
    pub store: Arc<StateStore>,
    pub fleet_path: PathBuf,
    pub git: GitConfig,
    candidate: Mutex<Option<String>>,
    last_applied: Mutex<Option<String>>,
    last_poll: Mutex<Instant>,
}

impl ConfigManager {
    pub fn new(store: Arc<StateStore>, fleet_path: PathBuf, git: GitConfig) -> Self {
        Self {
            store,
            fleet_path,
            git,
            candidate: Mutex::new(None),
            last_applied: Mutex::new(None),
            last_poll: Mutex::new(Instant::now() - Duration::from_secs(3600)),
        }
    }

    pub fn active_text(&self) -> Option<String> {
        self.store
            .get_update(&active_key(), now_ms())
            .and_then(|u| u.value.as_str().map(|s| s.to_string()))
    }

    fn active_source(&self) -> String {
        self.store
            .get_update(&active_key(), now_ms())
            .map(|u| u.version.controller_id)
            .unwrap_or_else(|| "unknown".to_string())
    }

    pub fn candidate_text(&self) -> Option<String> {
        self.candidate.lock().unwrap().clone()
    }

    pub fn configure(&self) -> Result<String, String> {
        let active = self.active_text().ok_or("no active configuration")?;
        let mut c = self.candidate.lock().unwrap();
        if c.is_none() {
            *c = Some(active.clone());
        }
        Ok(c.clone().unwrap_or(active))
    }

    pub fn discard(&self) {
        *self.candidate.lock().unwrap() = None;
    }

    pub fn load_override(&self, text: &str) -> Result<(), String> {
        let _: FleetConfig = toml::from_str(text).map_err(|e| format!("load parse: {e}"))?;
        *self.candidate.lock().unwrap() = Some(text.to_string());
        Ok(())
    }

    pub fn load_merge(&self, overlay: &str) -> Result<(), String> {
        let base = {
            let mut c = self.candidate.lock().unwrap();
            if c.is_none() {
                *c = self.active_text();
            }
            c.clone().ok_or("no active configuration and no candidate")?
        };
        let merged = merge_config_text(&base, overlay)?;
        let _: FleetConfig = toml::from_str(&merged).map_err(|e| format!("load merge parse: {e}"))?;
        *self.candidate.lock().unwrap() = Some(merged);
        Ok(())
    }

    fn current_or_active_candidate(&self) -> Result<String, String> {
        let mut c = self.candidate.lock().unwrap();
        if c.is_none() {
            *c = self.active_text();
        }
        c.clone().ok_or_else(|| "no active configuration and no candidate".to_string())
    }

    pub fn set_path(&self, path: &str, raw_value: &str) -> Result<String, String> {
        let base = self.current_or_active_candidate()?;
        let updated = set_config_path(&base, path, raw_value)?;
        *self.candidate.lock().unwrap() = Some(updated.clone());
        Ok(updated)
    }

    pub fn delete_path(&self, path: &str) -> Result<String, String> {
        let base = self.current_or_active_candidate()?;
        let updated = delete_config_path(&base, path)?;
        *self.candidate.lock().unwrap() = Some(updated.clone());
        Ok(updated)
    }

    pub fn compare(&self) -> Result<String, String> {
        let active = self.active_text().unwrap_or_default();
        let candidate = self.candidate_text().ok_or("no candidate configuration")?;
        Ok(unified_diff(&active, &candidate))
    }

    pub fn check_candidate(&self) -> Result<FleetConfig, String> {
        let candidate = self.candidate_text().ok_or("no candidate configuration")?;
        parse_fleet_text(&candidate)
    }

    fn write_file_atomic(&self, path: &Path, text: &str) -> Result<(), String> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|e| format!("create {}: {e}", parent.display()))?;
            }
        }
        let tmp = path.with_file_name(format!(
            ".{}.tmp.{}",
            path.file_name().and_then(|s| s.to_str()).unwrap_or("fleet.toml"),
            std::process::id()
        ));
        fs::write(&tmp, text).map_err(|e| format!("write {}: {e}", tmp.display()))?;
        fs::rename(&tmp, path).map_err(|e| format!("rename {}: {e}", path.display()))?;
        Ok(())
    }

    fn render_files(&self, text: &str) -> Result<(), String> {
        if !self.fleet_path.as_os_str().is_empty() {
            self.write_file_atomic(&self.fleet_path, text)?;
        }
        if let Some(dir) = &self.git.dir {
            self.ensure_git_repo()?;
            let repo_file = dir.join("fleet.toml");
            if repo_file != self.fleet_path {
                self.write_file_atomic(&repo_file, text)?;
            }
        }
        Ok(())
    }

    fn ensure_git_repo(&self) -> Result<(), String> {
        let Some(dir) = &self.git.dir else {
            return Ok(());
        };
        fs::create_dir_all(dir).map_err(|e| format!("git dir {}: {e}", dir.display()))?;
        if !dir.join(".git").exists() {
            run_git(dir, &["init", "-q"])?;
            run_git(dir, &["symbolic-ref", "HEAD", &format!("refs/heads/{}", self.git.branch)])?;
            run_git(dir, &["config", "user.name", "wifictl"])?;
            run_git(dir, &["config", "user.email", "wifictl@localhost"])?;
        }
        Ok(())
    }

    fn git_commit(&self, text: &str, message: &str) -> Result<bool, String> {
        let Some(dir) = &self.git.dir else {
            return Ok(false);
        };
        self.ensure_git_repo()?;
        self.render_files(text)?;
        run_git(dir, &["add", "--", "fleet.toml"])?;
        let status = Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(["diff", "--cached", "--quiet"])
            .status()
            .map_err(|e| format!("git diff: {e}"))?;
        if status.success() {
            return Ok(false);
        }
        run_git(dir, &["commit", "-q", "-m", message])?;
        Ok(true)
    }

    fn git_push(&self) -> Result<(), String> {
        let Some(dir) = &self.git.dir else {
            return Err("no git_dir configured".into());
        };
        let Some(remote) = &self.git.remote else {
            return Err("no git_remote configured".into());
        };
        run_git(dir, &["push", remote, &format!("HEAD:{}", self.git.branch)])?;
        Ok(())
    }

    fn commit_message(&self, kind: &str, actor: &str, comment: Option<&str>) -> String {
        let mut msg = format!("{kind} by {actor} on {}", self.store.controller_id());
        if let Some(c) = comment {
            if !c.is_empty() {
                msg.push_str(": ");
                msg.push_str(c);
            }
        }
        msg
    }

    /// Apply the active config text to derived state + files. Used for local
    /// commits and for changes received from a peer.
    fn apply_active_text(&self, text: &str) -> Result<usize, String> {
        let fleet = parse_fleet_text(text)?;
        let n = fleet::apply_fleet(&fleet, &self.store)?;
        self.render_files(text)?;
        *self.last_applied.lock().unwrap() = Some(text.to_string());
        Ok(n)
    }

    pub fn commit_with_deadline(
        &self,
        text: &str,
        actor: &str,
        comment: Option<&str>,
        confirmed_deadline_ms: Option<u64>,
    ) -> Result<CommitOutcome, String> {
        let _ = parse_fleet_text(text)?;
        let previous = self.active_text();
        if confirmed_deadline_ms.is_some() && previous.is_none() {
            return Err("commit confirmed requires a previous active configuration".into());
        }
        let mut outcome = CommitOutcome { committed: false, pushed: false, warning: None };
        if self.git.dir.is_some() {
            let msg = self.commit_message("commit", actor, comment);
            let committed = self.git_commit(text, &msg)?;
            outcome.committed = committed;
            if self.git.mode == GitMode::Upstream && self.git.remote.is_some() {
                if let Err(e) = self.git_push() {
                    if committed {
                        if let Some(dir) = &self.git.dir {
                            let _ = run_git(dir, &["reset", "--hard", "HEAD~1"]);
                        }
                    }
                    return Err(format!("upstream push failed: {e}"));
                }
                outcome.pushed = true;
            } else if self.git.remote.is_some() && self.git.push {
                match self.git_push() {
                    Ok(()) => outcome.pushed = true,
                    Err(e) => outcome.warning = Some(format!("git push failed: {e}")),
                }
            }
        }
        self.store.set_local(active_key(), serde_json::json!(text), None);
        self.apply_active_text(text)?;
        *self.candidate.lock().unwrap() = None;
        if let Some(deadline_ms) = confirmed_deadline_ms {
            let prev = previous.unwrap_or_default();
            let value = serde_json::to_value(ConfirmedRollback { deadline_ms, previous: prev })
                .map_err(|e| e.to_string())?;
            self.store.set_local(confirmed_key(), value, None);
        } else {
            self.store.set_local(confirmed_key(), serde_json::Value::Null, None);
        }
        Ok(outcome)
    }

    pub fn commit(
        &self,
        actor: &str,
        comment: Option<&str>,
        confirmed_minutes: Option<u64>,
    ) -> Result<CommitOutcome, String> {
        let candidate = self.candidate_text().ok_or("no candidate configuration")?;
        let deadline = confirmed_minutes.map(|m| now_ms().saturating_add(m.saturating_mul(60_000)));
        self.commit_with_deadline(&candidate, actor, comment, deadline)
    }

    pub fn confirm(&self) -> Result<(), String> {
        self.store.set_local(confirmed_key(), serde_json::Value::Null, None);
        Ok(())
    }

    fn confirmed(&self) -> Option<ConfirmedRollback> {
        let v = self.store.get(&confirmed_key(), now_ms())?;
        if v.is_null() {
            return None;
        }
        serde_json::from_value(v).ok()
    }

    pub fn rollback(&self, n: usize) -> Result<String, String> {
        if n == 0 {
            let active = self.active_text().ok_or("no active configuration")?;
            *self.candidate.lock().unwrap() = Some(active.clone());
            return Ok(active);
        }
        let Some(dir) = &self.git.dir else {
            return Err("rollback requires git_dir configured".into());
        };
        let spec = format!("HEAD~{n}:fleet.toml");
        let out = Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(["show", &spec])
            .output()
            .map_err(|e| format!("git show: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "rollback {n}: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        let text = String::from_utf8_lossy(&out.stdout).to_string();
        let _ = parse_fleet_text(&text)?;
        *self.candidate.lock().unwrap() = Some(text.clone());
        Ok(text)
    }

    pub fn git_log(&self) -> Result<String, String> {
        let Some(dir) = &self.git.dir else {
            return Err("no git_dir configured".into());
        };
        let out = Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(["log", "--format=%h %s", "--", "fleet.toml"])
            .output()
            .map_err(|e| format!("git log: {e}"))?;
        if !out.status.success() {
            return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
        }
        Ok(String::from_utf8_lossy(&out.stdout).to_string())
    }

    pub fn git_status(&self) -> Result<String, String> {
        let Some(dir) = &self.git.dir else {
            return Err("no git_dir configured".into());
        };
        let out = Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(["status", "--short", "--branch"])
            .output()
            .map_err(|e| format!("git status: {e}"))?;
        if !out.status.success() {
            return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
        }
        Ok(String::from_utf8_lossy(&out.stdout).to_string())
    }

    pub fn git_history(&self) -> Result<String, String> {
        let Some(dir) = &self.git.dir else {
            return Err("no git_dir configured".into());
        };
        let out = Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(["log", "-p", "--", "fleet.toml"])
            .output()
            .map_err(|e| format!("git history: {e}"))?;
        if !out.status.success() {
            return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
        }
        Ok(String::from_utf8_lossy(&out.stdout).to_string())
    }

    pub fn git_push_explicit(&self) -> Result<(), String> {
        self.git_push()
    }

    pub fn poll_upstream(&self) -> Result<Option<String>, String> {
        if self.git.mode != GitMode::Upstream {
            return Err("not in upstream git mode".into());
        }
        let Some(dir) = &self.git.dir else {
            return Err("upstream git mode requires git_dir".into());
        };
        let Some(remote) = &self.git.remote else {
            return Err("upstream git mode requires git_remote".into());
        };
        self.ensure_git_repo()?;
        run_git(dir, &["fetch", "-q", remote, &self.git.branch])?;
        let out = Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(["show", "FETCH_HEAD:fleet.toml"])
            .output()
            .map_err(|e| format!("git show FETCH_HEAD: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "upstream has no fleet.toml: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        let text = String::from_utf8_lossy(&out.stdout).to_string();
        if self.active_text().as_deref() == Some(text.as_str()) {
            return Ok(None);
        }
        let _ = parse_fleet_text(&text)?;
        run_git(dir, &["checkout", "-q", "-B", &self.git.branch, "FETCH_HEAD"])?;
        self.store.set_local(active_key(), serde_json::json!(text), None);
        self.apply_active_text(&text)?;
        Ok(Some(text))
    }

    pub fn startup(&self) -> Result<Option<String>, String> {
        if let Some(text) = self.active_text() {
            self.apply_active_text(&text)?;
            return Ok(Some(text));
        }
        if !self.fleet_path.as_os_str().is_empty() && self.fleet_path.exists() {
            let text = fs::read_to_string(&self.fleet_path)
                .map_err(|e| format!("read {}: {e}", self.fleet_path.display()))?;
            let _ = parse_fleet_text(&text)?;
            self.commit_with_deadline(&text, "bootstrap", Some("bootstrap from fleet.toml"), None)?;
            return Ok(Some(text));
        }
        Ok(None)
    }

    pub fn reload_from_file(&self, actor: &str) -> Result<CommitOutcome, String> {
        let text = fs::read_to_string(&self.fleet_path)
            .map_err(|e| format!("read {}: {e}", self.fleet_path.display()))?;
        let _ = parse_fleet_text(&text)?;
        if self.active_text().as_deref() == Some(text.as_str()) {
            self.apply_active_text(&text)?;
            return Ok(CommitOutcome { committed: false, pushed: false, warning: None });
        }
        self.commit_with_deadline(&text, actor, Some("reload from fleet.toml"), None)
    }

    pub fn tick(&self) -> Result<TickResult, String> {
        let mut res = TickResult::default();
        if let Some(update) = self.store.get_update(&active_key(), now_ms()) {
            if let Some(text) = update.value.as_str() {
                let changed = self.last_applied.lock().unwrap().as_deref() != Some(text);
                if changed {
                    if self.git.dir.is_some() {
                        let msg = self.commit_message(
                            "apply active",
                            &update.version.controller_id,
                            Some("synced from peer"),
                        );
                        let _ = self.git_commit(text, &msg);
                    }
                    self.apply_active_text(text)?;
                    res.active_changed = true;
                }
            }
        }
        if let Some(conf) = self.confirmed() {
            if now_ms() >= conf.deadline_ms {
                let _ = parse_fleet_text(&conf.previous)?;
                if self.git.dir.is_some() {
                    let msg = self.commit_message("rollback", "commit-confirmed", Some("timer expired"));
                    let _ = self.git_commit(&conf.previous, &msg);
                }
                self.store.set_local(active_key(), serde_json::json!(conf.previous), None);
                self.apply_active_text(&conf.previous)?;
                self.store.set_local(confirmed_key(), serde_json::Value::Null, None);
                res.rolled_back = true;
                res.active_changed = true;
            }
        }
        if self.git.mode == GitMode::Upstream && self.git.remote.is_some() {
            let due = {
                let last = self.last_poll.lock().unwrap();
                last.elapsed() >= Duration::from_secs(self.git.poll_s.max(1))
            };
            if due {
                *self.last_poll.lock().unwrap() = Instant::now();
                if let Ok(Some(_)) = self.poll_upstream() {
                    res.upstream_changed = true;
                    res.active_changed = true;
                }
            }
        }
        Ok(res)
    }
}

fn run_git(dir: &Path, args: &[&str]) -> Result<String, String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
        .map_err(|e| format!("git {}: {e}", args.join(" ")))?;
    if !out.status.success() {
        return Err(format!(
            "git {}: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::StateKey;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static NEXT: AtomicUsize = AtomicUsize::new(1);

    const BASE: &str = r#"
[site]
name = "lab"
country = "NL"

[profiles.lab-psk]
ssid = "lab-ssid"
encryption = "psk2"
key = "public-psk"
tunnel_mode = "vxlan"

[profiles.lab-eap]
ssid = "eap-ssid"
encryption = "wpa2"
tunnel_mode = "vxlan"
radius_server = "radius.example.com"
radius_secret = "radius-secret"

[groups.default]
band_2g = "lab-psk"
band_5g = "lab-psk"

[[ap]]
name = "ap1"
mgmt_ip = "10.0.0.1"
groups = ["default"]
"#;

    fn tempdir(tag: &str) -> PathBuf {
        let n = NEXT.fetch_add(1, Ordering::SeqCst);
        let d = std::env::temp_dir().join(format!("wifictl-config-{tag}-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn manager(tag: &str, with_git: bool) -> (Arc<ConfigManager>, PathBuf) {
        let dir = tempdir(tag);
        let fleet_path = dir.join("fleet.toml");
        let git_dir = if with_git { Some(dir.join("git")) } else { None };
        let store = Arc::new(StateStore::new("controller0"));
        let mgr = Arc::new(ConfigManager::new(
            store,
            fleet_path,
            GitConfig { dir: git_dir, mode: GitMode::Local, remote: None, branch: "main".into(), push: false, poll_s: 60 },
        ));
        (mgr, dir)
    }

    fn seed_ap_info(store: &Arc<StateStore>) {
        store.set_local(
            StateKey::UserField { client: "ap:ap1".into(), field: "ap_info".into() },
            serde_json::json!({"radios":[{"phy":"phy0","band":"2g"},{"phy":"phy1","band":"5g"}]}),
            None,
        );
    }

    #[test]
    fn validation_rejects_bad_references_and_duplicates() {
        let bad_ref = BASE.replace("band_2g = \"lab-psk\"", "band_2g = \"missing\"");
        assert!(parse_fleet_text(&bad_ref).unwrap_err().contains("unknown profile"));
        let dup = format!("{BASE}\n[[ap]]\nname = \"ap1\"\nmgmt_ip = \"10.0.0.2\"\n");
        assert!(parse_fleet_text(&dup).unwrap_err().contains("duplicate AP"));
        let bad_mode = BASE.replace("tunnel_mode = \"vxlan\"", "tunnel_mode = \"wat\"");
        assert!(parse_fleet_text(&bad_mode).unwrap_err().contains("tunnel_mode"));
    }

    #[test]
    fn validation_rejects_bad_vlan_and_multi_profile_config() {
        let multi = r#"
[site]
name = "lab"
country = "NL"

[vlans.100]
tunnel_mode = "vxlan"
vni = 5000
subnet = "10.255.100.0/24"

[profiles.p]
ssid = "multi-ssid"
encryption = "psk2"
key = "public-psk"
vlan = 100

[groups.g]
profiles_5g = ["p"]

[[ap]]
name = "ap1"
mgmt_ip = "10.0.0.1"
groups = ["g"]
"#;
        assert!(parse_fleet_text(multi).is_ok());

        let no_vni = multi.replace("vni = 5000\n", "");
        assert!(parse_fleet_text(&no_vni).unwrap_err().contains("explicit vni"));
        let zero_vni = multi.replace("vni = 5000", "vni = 0");
        assert!(parse_fleet_text(&zero_vni).unwrap_err().contains("out of range"));
        let vni_on_gre = multi.replace("tunnel_mode = \"vxlan\"", "tunnel_mode = \"gre\"");
        assert!(parse_fleet_text(&vni_on_gre).unwrap_err().contains("only valid for vxlan"));
        let bad_id = multi
            .replace("[vlans.100]", "[vlans.4095]")
            .replace("vlan = 100", "vlan = 4095");
        assert!(parse_fleet_text(&bad_id).unwrap_err().contains("out of range"));
        let unknown_vlan = multi.replace("vlan = 100", "vlan = 999");
        assert!(parse_fleet_text(&unknown_vlan).unwrap_err().contains("unknown vlan"));
        let bad_subnet = multi.replace(
            "subnet = \"10.255.100.0/24\"",
            "subnet = \"not-a-subnet\"",
        );
        assert!(parse_fleet_text(&bad_subnet).unwrap_err().contains("invalid subnet"));
        let missing_vlan = multi.replace("vlan = 100\n", "");
        assert!(parse_fleet_text(&missing_vlan).unwrap_err().contains("needs vlan"));
        let unknown_profile = multi.replace("profiles_5g = [\"p\"]", "profiles_5g = [\"missing\"]");
        assert!(parse_fleet_text(&unknown_profile)
            .unwrap_err()
            .contains("unknown profile"));
    }

    #[test]
    fn set_delete_and_merge_preserve_comments_and_order() {
        let commented = r#"# top comment
[site]
# country comment
name = "lab" # inline name
country = "NL"

[profiles.p]
ssid = "s"
encryption = "psk2"
key = "k"
"#;
        let updated = set_config_path(commented, "site.name", "newlab").unwrap();
        assert!(updated.contains("# top comment"));
        assert!(updated.contains("# country comment"));
        assert!(updated.contains("name = \"newlab\" # inline name"), "{updated}");
        assert!(updated.find("name =").unwrap() < updated.find("country =").unwrap());

        let added = set_config_path(&updated, "site.min_rate_2g", "12").unwrap();
        assert!(added.contains("min_rate_2g = 12"));
        let deleted = delete_config_path(&added, "site.min_rate_2g").unwrap();
        assert!(!deleted.contains("min_rate_2g"));
        assert!(deleted.contains("# country comment"));

        let ap_mtu = set_config_path(BASE, "ap[0].mtu", "1650").unwrap();
        assert!(ap_mtu.contains("mtu = 1650"));
        let nested = set_config_path(BASE, "ap[0].uci.system.led_blue.default", "\"0\"").unwrap();
        assert!(nested.contains("default = \"0\""), "{nested}");

        let merged = merge_config_text(commented, "[profiles.p]\nkey = \"k2\"\n").unwrap();
        assert!(merged.contains("# top comment"));
        assert!(merged.contains("key = \"k2\""));
        assert!(merged.find("ssid =").unwrap() < merged.find("encryption =").unwrap());
    }

    #[test]
    fn diff_only_shows_changed_hunks() {
        let changed = BASE.replace("ssid = \"lab-ssid\"", "ssid = \"new-ssid\"");
        let d = unified_diff(BASE, &changed);
        assert!(d.contains("-ssid = \"lab-ssid\""));
        assert!(d.contains("+ssid = \"new-ssid\""));
        assert!(d.lines().count() < BASE.lines().count(), "diff should not dump full config: {d}");
        assert!(!d.contains("mgmt_ip = \"10.0.0.1\""));
    }

    #[test]
    fn configure_load_compare_commit_and_no_redaction() {
        let (mgr, dir) = manager("workflow", true);
        seed_ap_info(&mgr.store);
        fs::write(&mgr.fleet_path, BASE).unwrap();
        mgr.startup().unwrap();
        assert!(mgr.active_text().unwrap().contains("public-psk"));
        assert!(mgr.active_text().unwrap().contains("radius-secret"));

        let changed = BASE.replace("ssid = \"lab-ssid\"", "ssid = \"new-ssid\"");
        mgr.configure().unwrap();
        mgr.load_override(&changed).unwrap();
        let diff = mgr.compare().unwrap();
        assert!(diff.contains("-ssid = \"lab-ssid\""));
        assert!(diff.contains("+ssid = \"new-ssid\""));
        // commit check does not activate
        let _ = mgr.check_candidate().unwrap();
        assert_eq!(mgr.active_text().unwrap(), BASE);
        let out = mgr.commit("controller0", Some("change ssid"), None).unwrap();
        assert!(out.committed);
        assert!(mgr.active_text().unwrap().contains("new-ssid"));
        assert!(mgr.active_text().unwrap().contains("public-psk"));
        assert!(mgr.candidate_text().is_none());
        let profile = mgr
            .store
            .get(
                &StateKey::UserField { client: "ap:ap1".into(), field: "profile:default_radio0".into() },
                now_ms(),
            )
            .unwrap();
        assert_eq!(profile["ssid"], "new-ssid");
        let log = mgr.git_log().unwrap();
        assert!(log.contains("change ssid"));
        assert!(log.contains("controller0"));
        let history = mgr.git_history().unwrap();
        assert!(history.contains("change ssid"));
        assert!(history.contains("diff --git a/fleet.toml b/fleet.toml"));
        assert!(history.contains("+ssid = \"new-ssid\""));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn load_merge_merges_tables_and_rollback_loads_candidate() {
        let (mgr, dir) = manager("merge", true);
        fs::write(&mgr.fleet_path, BASE).unwrap();
        mgr.startup().unwrap();
        let first = BASE.replace("ssid = \"lab-ssid\"", "ssid = \"first\"");
        mgr.configure().unwrap();
        mgr.load_override(&first).unwrap();
        mgr.commit("controller0", Some("first"), None).unwrap();
        let second = BASE.replace("ssid = \"lab-ssid\"", "ssid = \"second\"");
        mgr.configure().unwrap();
        mgr.load_override(&second).unwrap();
        mgr.commit("controller0", Some("second"), None).unwrap();

        let rb = mgr.rollback(1).unwrap();
        assert!(rb.contains("first"));
        assert_eq!(mgr.candidate_text().unwrap(), rb);

        let overlay = "[profiles.lab-psk]\nkey = \"merged-psk\"\n";
        mgr.load_merge(overlay).unwrap();
        let cand = mgr.candidate_text().unwrap();
        assert!(cand.contains("merged-psk"));
        assert!(cand.contains("ssid = \"first\""));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn commit_confirmed_rolls_back_and_confirm_cancels() {
        let (mgr, dir) = manager("confirmed", true);
        fs::write(&mgr.fleet_path, BASE).unwrap();
        mgr.startup().unwrap();
        let changed = BASE.replace("ssid = \"lab-ssid\"", "ssid = \"confirmed\"");
        mgr.configure().unwrap();
        mgr.load_override(&changed).unwrap();
        mgr.commit_with_deadline(&changed, "controller0", Some("confirmed"), Some(now_ms() + 10))
            .unwrap();
        assert!(mgr.active_text().unwrap().contains("confirmed"));
        std::thread::sleep(Duration::from_millis(20));
        let t = mgr.tick().unwrap();
        assert!(t.rolled_back);
        assert!(mgr.active_text().unwrap().contains("lab-ssid"));

        mgr.configure().unwrap();
        mgr.load_override(&changed).unwrap();
        mgr.commit("controller0", Some("confirmed 2"), Some(1)).unwrap();
        mgr.confirm().unwrap();
        std::thread::sleep(Duration::from_millis(20));
        let t = mgr.tick().unwrap();
        assert!(!t.rolled_back);
        assert!(mgr.active_text().unwrap().contains("confirmed"));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn peer_active_config_applies_on_tick() {
        let (a, dir) = manager("peer-a", true);
        fs::write(&a.fleet_path, BASE).unwrap();
        a.startup().unwrap();
        let changed = BASE.replace("ssid = \"lab-ssid\"", "ssid = \"from-peer\"");
        a.configure().unwrap();
        a.load_override(&changed).unwrap();
        let update = a.store.set_local(active_key(), serde_json::json!(changed), None);

        let store_b = Arc::new(StateStore::new("controller1"));
        store_b.apply_remote(update);
        let b = Arc::new(ConfigManager::new(
            store_b,
            dir.join("peer-fleet.toml"),
            GitConfig { dir: Some(dir.join("peer-git")), ..Default::default() },
        ));
        let t = b.tick().unwrap();
        assert!(t.active_changed);
        assert_eq!(b.active_text().unwrap(), changed);
        assert!(fs::read_to_string(&b.fleet_path).unwrap().contains("from-peer"));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn local_git_mode_pushes_to_remote() {
        let dir = tempdir("push");
        let bare = dir.join("remote.git");
        fs::create_dir_all(&bare).unwrap();
        run_git(&bare, &["init", "--bare", "-q"]).unwrap();
        let store = Arc::new(StateStore::new("controller0"));
        let mgr = ConfigManager::new(
            store,
            dir.join("fleet.toml"),
            GitConfig {
                dir: Some(dir.join("git")),
                mode: GitMode::Local,
                remote: Some(bare.to_string_lossy().to_string()),
                branch: "main".into(),
                push: true,
                poll_s: 60,
            },
        );
        fs::write(&mgr.fleet_path, BASE).unwrap();
        mgr.startup().unwrap();
        let changed = BASE.replace("ssid = \"lab-ssid\"", "ssid = \"pushed\"");
        mgr.configure().unwrap();
        mgr.load_override(&changed).unwrap();
        let out = mgr.commit("controller0", Some("push me"), None).unwrap();
        assert!(out.pushed, "warning={:?}", out.warning);
        assert!(mgr.git_status().unwrap().contains("## main"));
        let out = Command::new("git")
            .arg("--git-dir")
            .arg(&bare)
            .args(["log", "--format=%s", "--all"])
            .output()
            .unwrap();
        let log = String::from_utf8_lossy(&out.stdout);
        assert!(log.contains("push me"));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn upstream_mode_fetches_and_applies_remote_commit() {
        let dir = tempdir("upstream");
        let bare = dir.join("remote.git");
        fs::create_dir_all(&bare).unwrap();
        run_git(&bare, &["init", "--bare", "-q"]).unwrap();
        let work = dir.join("work");
        run_git(&dir, &["clone", "-q", &bare.to_string_lossy(), &work.to_string_lossy()]).unwrap();
        run_git(&work, &["config", "user.name", "test"]).unwrap();
        run_git(&work, &["config", "user.email", "test@example.com"]).unwrap();
        let remote_cfg = BASE.replace("ssid = \"lab-ssid\"", "ssid = \"upstream-ssid\"");
        fs::write(work.join("fleet.toml"), &remote_cfg).unwrap();
        run_git(&work, &["add", "--", "fleet.toml"]).unwrap();
        run_git(&work, &["commit", "-q", "-m", "upstream change"]).unwrap();
        run_git(&work, &["push", "-q", "origin", "HEAD:main"]).unwrap();

        let store = Arc::new(StateStore::new("controller0"));
        let mgr = ConfigManager::new(
            store,
            dir.join("fleet.toml"),
            GitConfig {
                dir: Some(dir.join("controller-git")),
                mode: GitMode::Upstream,
                remote: Some(bare.to_string_lossy().to_string()),
                branch: "main".into(),
                push: true,
                poll_s: 60,
            },
        );
        let got = mgr.poll_upstream().unwrap().unwrap();
        assert!(got.contains("upstream-ssid"));
        assert_eq!(mgr.active_text().unwrap(), got);
        assert!(fs::read_to_string(&mgr.fleet_path).unwrap().contains("upstream-ssid"));
        let _ = fs::remove_dir_all(dir);
    }

}
