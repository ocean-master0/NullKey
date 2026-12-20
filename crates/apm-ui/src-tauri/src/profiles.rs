//! Multi-Profile Vault Registry (`Doc 26`).
//!
//! Stores strictly non-secret profile metadata (`name`, `color`, `base_dir`, shared AI model path)
//! in `<root_appdata_dir>/profiles.json`. Never stores Master Passwords, DEKs, PQ keys, or Decoy
//! vault entries.

use std::fs;
use std::path::{Component, Path, PathBuf};

use apm_core::config::PathConfig;
use apm_core::db::Database;
use apm_core::fs_security::{replace_file_safely, restrict_file_to_owner};
use apm_crypto::kdf::verify_argon2_phc;
use apm_crypto::legacy::verify_v1_master_password;
use chrono::Utc;
use serde::{Deserialize, Serialize};

use crate::error::{IpcError, IpcResult};

const REGISTRY_FILENAME: &str = "profiles.json";
pub const DEFAULT_PROFILE_ID: &str = "default";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProfileColor {
    Emerald,
    Sky,
    Amber,
    Rose,
    Violet,
}

impl ProfileColor {
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "sky" | "blue" => Self::Sky,
            "amber" | "gold" => Self::Amber,
            "rose" | "red" => Self::Rose,
            "violet" | "purple" => Self::Violet,
            _ => Self::Emerald,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Emerald => "emerald",
            Self::Sky => "sky",
            Self::Amber => "amber",
            Self::Rose => "rose",
            Self::Violet => "violet",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultProfileEntry {
    pub id: String,
    pub name: String,
    pub color: ProfileColor,
    pub base_dir: PathBuf,
    pub created_at: String,
    pub last_unlocked_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProfilesRegistry {
    pub schema_version: u32,
    pub active_profile_id: String,
    pub shared_ai_model_dir: Option<PathBuf>,
    pub shared_ai_model_id: Option<String>,
    pub profiles: Vec<VaultProfileEntry>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProfileSummaryView {
    pub id: String,
    pub name: String,
    pub color: String,
    pub base_dir: String,
    pub initialized: bool,
    pub dir_accessible: bool,
    pub active: bool,
    pub last_unlocked_at: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProfilesListResponse {
    pub active_profile_id: String,
    pub profiles: Vec<ProfileSummaryView>,
}

fn registry_path(root_dir: &Path) -> PathBuf {
    root_dir.join(REGISTRY_FILENAME)
}

fn strip_unc_prefix(p: PathBuf) -> PathBuf {
    #[cfg(windows)]
    {
        let s = p.to_string_lossy();
        if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
            return PathBuf::from(format!(r"\\{rest}"));
        }
        if let Some(rest) = s.strip_prefix(r"\\?\") {
            return PathBuf::from(rest);
        }
    }
    p
}

fn normalize_path_for_overlap(p: &Path) -> PathBuf {
    let abs = if p.is_absolute() {
        p.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(p)
    };
    let mut clean = PathBuf::new();
    for comp in abs.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                clean.pop();
            }
            other => clean.push(other.as_os_str()),
        }
    }

    // Canonicalize nearest existing ancestor so `existing` and `existing\nested` match even before `nested` exists.
    let mut prefix = clean.as_path();
    let mut tail_parts = Vec::new();
    let canonical_base = loop {
        if prefix.exists() {
            let can = fs::canonicalize(prefix).unwrap_or_else(|_| prefix.to_path_buf());
            break strip_unc_prefix(can);
        }
        let Some(name) = prefix.file_name() else {
            break strip_unc_prefix(clean.clone());
        };
        tail_parts.push(name.to_os_string());
        match prefix.parent() {
            Some(parent) => prefix = parent,
            None => break strip_unc_prefix(clean.clone()),
        }
    };
    let mut joined = canonical_base;
    for part in tail_parts.into_iter().rev() {
        joined.push(part);
    }

    #[cfg(windows)]
    {
        PathBuf::from(joined.to_string_lossy().to_ascii_lowercase())
    }
    #[cfg(not(windows))]
    {
        joined
    }
}

pub fn paths_overlap(a: &Path, b: &Path) -> bool {
    let na = normalize_path_for_overlap(a);
    let nb = normalize_path_for_overlap(b);
    na == nb || na.starts_with(&nb) || nb.starts_with(&na)
}

fn profile_conflicts_with_candidate(root_dir: &Path, existing: &Path, candidate: &Path) -> bool {
    let norm_root = normalize_path_for_overlap(root_dir);
    let norm_existing = normalize_path_for_overlap(existing);
    let norm_cand = normalize_path_for_overlap(candidate);
    if norm_existing == norm_root {
        // Legacy root profile keeps its vault inside `<root>/data`, `<root>/exports`, `<root>/logs`
        // while allowing sibling profiles in `<root>/profiles/<id>`.
        if norm_cand == norm_root || norm_root.starts_with(&norm_cand) {
            return true;
        }
        for sub in ["data", "exports", "logs"] {
            if paths_overlap(&existing.join(sub), candidate) {
                return true;
            }
        }
        false
    } else {
        paths_overlap(existing, candidate)
    }
}

pub fn profile_is_dir_accessible(base_dir: &Path) -> bool {
    if base_dir.exists() {
        return base_dir.is_dir();
    }
    // Check if the nearest existing ancestor (e.g. drive root or %APPDATA%) is mounted/accessible
    let mut probe = Some(base_dir);
    while let Some(cur) = probe {
        if cur.exists() {
            return cur.is_dir();
        }
        probe = cur.parent();
    }
    false
}

pub fn profile_is_initialized(base_dir: &Path) -> bool {
    let paths = PathConfig::from_base(base_dir);
    let db_path = paths.db_path();
    if !db_path.is_file() {
        return false;
    }
    // Fail-closed: if `passwords.db` exists (even if locked/corrupt), treat as initialized so
    // deletion never skips auth checks (`BUG-001`).
    Database::open_readonly(db_path)
        .and_then(|db| db.has_master_auth())
        .unwrap_or(true)
}

impl ProfilesRegistry {
    /// Load `profiles.json` or cleanly wrap an existing single-vault root directory as `"default"`.
    pub fn load_or_bootstrap(root_dir: &Path) -> Self {
        let _ = fs::create_dir_all(root_dir);
        let reg_file = registry_path(root_dir);
        if reg_file.is_file()
            && let Ok(text) = fs::read_to_string(&reg_file)
            && let Ok(mut reg) = serde_json::from_str::<Self>(&text)
            && !reg.profiles.is_empty()
        {
            if !reg.profiles.iter().any(|p| p.id == reg.active_profile_id)
                || reg
                    .profiles
                    .iter()
                    .find(|p| p.id == reg.active_profile_id)
                    .is_some_and(|p| !profile_is_dir_accessible(&p.base_dir))
            {
                if let Some(accessible) = reg
                    .profiles
                    .iter()
                    .find(|p| profile_is_dir_accessible(&p.base_dir))
                {
                    reg.active_profile_id = accessible.id.clone();
                } else {
                    reg.active_profile_id = reg.profiles[0].id.clone();
                }
            }
            return reg;
        }

        // Preserve any already-configured AI directory/model from initial single-vault DB
        let default_paths = PathConfig::from_base(root_dir);
        let mut shared_ai_model_dir = None;
        let mut shared_ai_model_id = None;
        if default_paths.db_path().is_file()
            && let Ok(db) = Database::open(default_paths.db_path())
        {
            shared_ai_model_dir = db
                .get_setting::<String>(crate::state::SETTING_AI_MODEL_DIR)
                .ok()
                .flatten()
                .filter(|s| !s.trim().is_empty())
                .map(PathBuf::from);
            shared_ai_model_id = db
                .get_setting::<String>(crate::state::SETTING_AI_MODEL_ID)
                .ok()
                .flatten()
                .filter(|s| !s.trim().is_empty());
        }

        let reg = Self {
            schema_version: 1,
            active_profile_id: DEFAULT_PROFILE_ID.to_string(),
            shared_ai_model_dir,
            shared_ai_model_id,
            profiles: vec![VaultProfileEntry {
                id: DEFAULT_PROFILE_ID.to_string(),
                name: "Personal".to_string(),
                color: ProfileColor::Emerald,
                base_dir: root_dir.to_path_buf(),
                created_at: Utc::now().to_rfc3339(),
                last_unlocked_at: None,
            }],
        };
        let _ = reg.save(root_dir);
        reg
    }

    pub fn save(&self, root_dir: &Path) -> IpcResult<()> {
        let map_io = |e: std::io::Error| IpcError::new("STORAGE_ERROR", e.to_string());
        fs::create_dir_all(root_dir).map_err(map_io)?;
        let path = registry_path(root_dir);
        static TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let seq = TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let tmp = root_dir.join(format!(
            "{REGISTRY_FILENAME}.tmp.{}.{}",
            std::process::id(),
            seq
        ));
        let json = serde_json::to_string_pretty(self).map_err(|e| {
            IpcError::new("STORAGE_ERROR", format!("serialize profiles error: {e}"))
        })?;
        if let Err(e) = fs::write(&tmp, json) {
            let _ = fs::remove_file(&tmp);
            return Err(map_io(e));
        }
        let _ = restrict_file_to_owner(&tmp);
        replace_file_safely(&tmp, &path).map_err(map_io)?;
        Ok(())
    }

    pub fn active_entry(&self) -> Option<&VaultProfileEntry> {
        self.profiles
            .iter()
            .find(|p| p.id == self.active_profile_id)
            .or_else(|| self.profiles.first())
    }

    pub fn find(&self, id: &str) -> Option<&VaultProfileEntry> {
        self.profiles.iter().find(|p| p.id == id)
    }

    pub fn find_mut(&mut self, id: &str) -> Option<&mut VaultProfileEntry> {
        self.profiles.iter_mut().find(|p| p.id == id)
    }

    pub fn to_list_response(&self) -> ProfilesListResponse {
        let profiles = self
            .profiles
            .iter()
            .map(|p| {
                let accessible = profile_is_dir_accessible(&p.base_dir);
                ProfileSummaryView {
                    id: p.id.clone(),
                    name: p.name.clone(),
                    color: p.color.as_str().to_string(),
                    base_dir: p.base_dir.to_string_lossy().into_owned(),
                    initialized: accessible && profile_is_initialized(&p.base_dir),
                    dir_accessible: accessible,
                    active: p.id == self.active_profile_id,
                    last_unlocked_at: p.last_unlocked_at.clone(),
                }
            })
            .collect();
        ProfilesListResponse {
            active_profile_id: self.active_profile_id.clone(),
            profiles,
        }
    }

    pub fn validate_name(&self, name: &str, ignore_id: Option<&str>) -> IpcResult<String> {
        let trimmed = name.trim();
        let count = trimmed.chars().count();
        if count == 0 || count > 32 {
            return Err(IpcError::new(
                "VALIDATION_ERROR",
                "Profile name must be between 1 and 32 characters.",
            ));
        }
        let lower = trimmed.to_ascii_lowercase();
        if self
            .profiles
            .iter()
            .any(|p| ignore_id != Some(p.id.as_str()) && p.name.to_ascii_lowercase() == lower)
        {
            return Err(IpcError::new(
                "VALIDATION_ERROR",
                format!("A vault profile named '{trimmed}' already exists."),
            ));
        }
        Ok(trimmed.to_string())
    }

    pub fn register_profile(
        &mut self,
        root_dir: &Path,
        name: &str,
        color: ProfileColor,
        custom_dir: Option<&str>,
        require_existing_vault: bool,
    ) -> IpcResult<VaultProfileEntry> {
        let valid_name = self.validate_name(name, None)?;
        let raw_id = apm_crypto::memlock::random_bytes::<4>()
            .map_err(|e| IpcError::new("CRYPTO_ERROR", e.to_string()))?;
        let id = format!("prof-{}", hex::encode(raw_id));
        let base_dir = match custom_dir.map(str::trim).filter(|s| !s.is_empty()) {
            Some(dir) => PathBuf::from(dir),
            None => root_dir.join("profiles").join(&id),
        };

        if !profile_is_dir_accessible(&base_dir) {
            return Err(IpcError::new(
                "VALIDATION_ERROR",
                format!(
                    "Destination drive or folder '{}' is not accessible.",
                    base_dir.display()
                ),
            ));
        }

        if let Some(conflict) = self
            .profiles
            .iter()
            .find(|p| profile_conflicts_with_candidate(root_dir, &p.base_dir, &base_dir))
        {
            return Err(IpcError::new(
                "VALIDATION_ERROR",
                format!(
                    "Folder '{}' overlaps with existing profile '{}' ({}). Choose a separate directory.",
                    base_dir.display(),
                    conflict.name,
                    conflict.base_dir.display()
                ),
            ));
        }

        if require_existing_vault {
            let db_path = PathConfig::from_base(&base_dir).db_path();
            if !db_path.is_file() || !profile_is_initialized(&base_dir) {
                return Err(IpcError::new(
                    "VALIDATION_ERROR",
                    format!(
                        "No initialized NullKey vault (data/passwords.db) found in '{}'.",
                        base_dir.display()
                    ),
                ));
            }
        } else {
            let paths = PathConfig::from_base(&base_dir);
            paths.ensure_dirs().map_err(IpcError::from)?;
        }

        let entry = VaultProfileEntry {
            id,
            name: valid_name,
            color,
            base_dir,
            created_at: Utc::now().to_rfc3339(),
            last_unlocked_at: None,
        };
        self.profiles.push(entry.clone());
        self.save(root_dir)?;
        Ok(entry)
    }

    pub fn verify_target_master_password_with_iters(
        target: &VaultProfileEntry,
        password: &str,
        pbkdf2_iterations: u32,
    ) -> IpcResult<()> {
        let paths = PathConfig::from_base(&target.base_dir);
        let db_path = paths.db_path();
        if !db_path.is_file() {
            return Ok(());
        }
        let db = Database::open(db_path).map_err(IpcError::from)?;
        if !db.has_master_auth().map_err(IpcError::from)? {
            return Ok(());
        }
        let (stored_hash, stored_salt) = db
            .get_master_password_hash()
            .map_err(IpcError::from)?
            .ok_or_else(|| IpcError::new("AUTH_ERROR", "Master verifier missing."))?;
        let hash_str = std::str::from_utf8(&stored_hash)
            .map_err(|_| IpcError::new("AUTH_ERROR", "Invalid master verifier encoding."))?;
        let valid = if hash_str.starts_with("$argon2") {
            verify_argon2_phc(password, hash_str)
        } else {
            verify_v1_master_password(password, &stored_hash, &stored_salt, pbkdf2_iterations)
                .map_err(IpcError::from)?
        };
        if !valid {
            return Err(IpcError::new(
                "AUTH_ERROR",
                "Incorrect Master Password for the selected vault profile.",
            ));
        }
        Ok(())
    }

    /// Removes an already-authenticated profile entry from the registry and optionally deletes its data.
    pub fn remove_profile_entry_verified(
        &mut self,
        root_dir: &Path,
        profile_id: &str,
        delete_files: bool,
    ) -> IpcResult<String> {
        if self.profiles.len() <= 1 {
            return Err(IpcError::new(
                "VALIDATION_ERROR",
                "Cannot delete the only remaining vault profile.",
            ));
        }
        let idx = self
            .profiles
            .iter()
            .position(|p| p.id == profile_id)
            .ok_or_else(|| IpcError::new("NOT_FOUND", "Vault profile not found."))?;
        let target = self.profiles[idx].clone();

        self.profiles.remove(idx);
        if self.active_profile_id == profile_id {
            self.active_profile_id = self.profiles[0].id.clone();
        }
        self.save(root_dir)?;

        if delete_files && profile_is_dir_accessible(&target.base_dir) {
            let norm_root = normalize_path_for_overlap(root_dir);
            let norm_target = normalize_path_for_overlap(&target.base_dir);
            let norm_managed_profiles = normalize_path_for_overlap(&root_dir.join("profiles"));
            let is_managed_subdir = norm_target != norm_managed_profiles
                && norm_target.starts_with(&norm_managed_profiles);
            if norm_root == norm_target || !is_managed_subdir {
                // Only remove vault-owned `data`/`exports` subdirectories for root or custom folders (`BUG-001`).
                for sub in ["data", "exports"] {
                    let sub_path = target.base_dir.join(sub);
                    if sub_path.is_dir() {
                        let _ = fs::remove_dir_all(sub_path);
                    }
                }
            } else {
                let _ = fs::remove_dir_all(&target.base_dir);
            }
        }

        Ok(self.active_profile_id.clone())
    }
}
