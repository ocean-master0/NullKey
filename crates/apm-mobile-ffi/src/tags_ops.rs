//! `Phase 6C` Synced Tags & Hierarchical Folders (Zero-Desktop-Break CRDT LWW).
//!
//! Architecture choice:
//! - Desktop `v2.3.5` enforces an upper-bound schema check (`user_version > 3` rejected).
//! - Therefore tags & folders live encrypted inside `settings["mobile_tags_v1"]` under `VaultDEK`
//!   (`XChaCha20-Poly1305`), keeping `PRAGMA user_version = 3` untouched and 100% Desktop-safe.
//! - Every tag/folder and every `item_sync_uuid -> tag_id` edge carries a fixed-width hex `Hlc`
//!   timestamp + tombstone boolean, enabling deterministic LWW CRDT convergence via
//!   `export_sync_envelope()` / `merge_sync_envelope()`.

use std::collections::{BTreeMap, HashSet};
use std::time::{SystemTime, UNIX_EPOCH};

use apm_core::audit_log::append_sealed_audit_event;
use apm_core::auth::VaultSession;
use apm_core::local_state::LocalStateDb;
use apm_core::sync_delta::{Hlc, load_sync_flags_map};
use apm_crypto::aead::{decrypt_v3_field_b64, encrypt_v3_field_b64};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::types::{ItemTagsEntryView, MobileError, TagFolderView, TagsMergeResultView};

const SETTING_TAGS: &str = "mobile_tags_v1";
const CTX_TAGS: &[u8] = b"apm/v3/tags";
const AAD_TAGS: &[u8] = b"mobile_tags_v1";
const MAX_TAGS: usize = 500;
const MAX_NAME_LEN: usize = 48;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub(crate) struct TagStore {
    #[serde(default)]
    pub tags: BTreeMap<String, StoredTag>,
    /// `item_sync_uuid -> (tag_id -> assignment edge)`
    #[serde(default)]
    pub assignments: BTreeMap<String, BTreeMap<String, TagAssignmentEdge>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct StoredTag {
    pub id: String,
    pub name: String,
    pub color_hex: String,
    pub parent_id: Option<String>,
    pub deleted: bool,
    pub updated_hlc: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct TagAssignmentEdge {
    pub assigned: bool,
    pub updated_hlc: String,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn next_hlc(local_state: &LocalStateDb, prev: Option<&str>) -> Result<String, MobileError> {
    let dev = local_state.get_or_create_device_id()?;
    let prev_hlc = prev.and_then(|s| Hlc::parse(s).ok());
    Ok(Hlc::tick_local(prev_hlc.as_ref(), now_ms(), &dev)?.to_wire())
}

fn load_store(session: &VaultSession) -> Result<TagStore, MobileError> {
    if session.is_duress {
        return Ok(TagStore::default());
    }
    let Some(enc) = session.db.get_setting::<String>(SETTING_TAGS)? else {
        return Ok(TagStore::default());
    };
    let json = decrypt_v3_field_b64(&enc, session.dek(), CTX_TAGS, AAD_TAGS)?;
    serde_json::from_str(&json).map_err(|e| MobileError::Internal {
        msg: format!("corrupted tag store: {e}"),
    })
}

fn save_store(session: &VaultSession, store: &TagStore) -> Result<(), MobileError> {
    if session.is_duress {
        return Err(MobileError::AuthFailed {
            msg: "Tags are unavailable in decoy session".into(),
        });
    }
    let json = Zeroizing::new(
        serde_json::to_string(store).map_err(|e| MobileError::Internal {
            msg: format!("failed serializing tags: {e}"),
        })?,
    );
    let enc = encrypt_v3_field_b64(&json, session.dek(), CTX_TAGS, AAD_TAGS)?;
    session.db.save_setting(SETTING_TAGS, &enc)?;
    Ok(())
}

fn validate_color_hex(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.len() == 7
        && trimmed.starts_with('#')
        && trimmed[1..].bytes().all(|b| b.is_ascii_hexdigit())
    {
        trimmed.to_ascii_uppercase()
    } else {
        "#047857".to_string()
    }
}

fn creates_cycle(tags: &BTreeMap<String, StoredTag>, tag_id: &str, new_parent: &str) -> bool {
    let mut cur = Some(new_parent);
    let mut seen = HashSet::new();
    while let Some(pid) = cur {
        if pid == tag_id || !seen.insert(pid) {
            return true;
        }
        cur = tags.get(pid).and_then(|t| t.parent_id.as_deref());
    }
    false
}

fn resolve_item_sync_uuid(
    session: &VaultSession,
    category: &str,
    row_id: &str,
) -> Result<String, MobileError> {
    let flags = load_sync_flags_map(&session.db, category)?;
    flags
        .get(row_id)
        .map(|(uuid, _, _)| uuid.clone())
        .ok_or_else(|| MobileError::NotFound {
            msg: format!("entry {category}:{row_id} has no sync_uuid"),
        })
}

pub fn list_tags(session: &VaultSession) -> Result<Vec<TagFolderView>, MobileError> {
    let store = load_store(session)?;
    let mut counts: BTreeMap<&str, u32> = BTreeMap::new();
    for edges in store.assignments.values() {
        for (tid, edge) in edges {
            if edge.assigned {
                *counts.entry(tid.as_str()).or_insert(0) += 1;
            }
        }
    }
    let mut out: Vec<TagFolderView> = store
        .tags
        .values()
        .filter(|t| !t.deleted)
        .map(|t| TagFolderView {
            id: t.id.clone(),
            name: t.name.clone(),
            color_hex: t.color_hex.clone(),
            parent_id: t.parent_id.clone(),
            item_count: counts.get(t.id.as_str()).copied().unwrap_or(0),
            updated_hlc: t.updated_hlc.clone(),
        })
        .collect();
    out.sort_by(|a, b| {
        a.name
            .to_ascii_lowercase()
            .cmp(&b.name.to_ascii_lowercase())
    });
    Ok(out)
}

pub fn upsert_tag(
    session: &VaultSession,
    local_state: &LocalStateDb,
    id: Option<String>,
    name: &str,
    color_hex: &str,
    parent_id: Option<String>,
) -> Result<TagFolderView, MobileError> {
    let clean_name = name.trim();
    if clean_name.is_empty() || clean_name.chars().count() > MAX_NAME_LEN {
        return Err(MobileError::InvalidInput {
            msg: format!("Tag name must be 1..={MAX_NAME_LEN} characters."),
        });
    }
    let mut store = load_store(session)?;
    let active_count = store.tags.values().filter(|t| !t.deleted).count();
    let tag_id = id
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| Uuid::new_v4().to_string());

    if !store.tags.contains_key(&tag_id) && active_count >= MAX_TAGS {
        return Err(MobileError::InvalidInput {
            msg: "Maximum of 500 tags/folders reached.".into(),
        });
    }

    let clean_parent = parent_id
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    if let Some(ref pid) = clean_parent {
        let Some(p) = store.tags.get(pid) else {
            return Err(MobileError::NotFound {
                msg: "Parent folder not found.".into(),
            });
        };
        if p.deleted || creates_cycle(&store.tags, &tag_id, pid) {
            return Err(MobileError::InvalidInput {
                msg: "Invalid parent folder (deleted or circular hierarchy).".into(),
            });
        }
    }

    let prev_hlc = store.tags.get(&tag_id).map(|t| t.updated_hlc.as_str());
    let hlc = next_hlc(local_state, prev_hlc)?;
    let color = validate_color_hex(color_hex);

    store.tags.insert(
        tag_id.clone(),
        StoredTag {
            id: tag_id.clone(),
            name: clean_name.to_string(),
            color_hex: color.clone(),
            parent_id: clean_parent.clone(),
            deleted: false,
            updated_hlc: hlc.clone(),
        },
    );
    save_store(session, &store)?;
    let _ = append_sealed_audit_event(
        &session.db,
        session.dek(),
        "TAG_UPSERTED",
        "info",
        &format!("id={tag_id}"),
    );

    let count = store
        .assignments
        .values()
        .filter(|m| m.get(&tag_id).is_some_and(|e| e.assigned))
        .count() as u32;

    Ok(TagFolderView {
        id: tag_id,
        name: clean_name.to_string(),
        color_hex: color,
        parent_id: clean_parent,
        item_count: count,
        updated_hlc: hlc,
    })
}

pub fn delete_tag(
    session: &VaultSession,
    local_state: &LocalStateDb,
    tag_id: &str,
) -> Result<bool, MobileError> {
    let tid = tag_id.trim();
    let mut store = load_store(session)?;
    let Some(existing) = store.tags.get(tid).cloned() else {
        return Ok(false);
    };
    if existing.deleted {
        return Ok(false);
    }
    let hlc = next_hlc(local_state, Some(&existing.updated_hlc))?;
    store.tags.insert(
        tid.to_string(),
        StoredTag {
            deleted: true,
            updated_hlc: hlc.clone(),
            ..existing
        },
    );
    // Reparent children to root so sub-folders are never orphaned.
    let child_ids: Vec<String> = store
        .tags
        .values()
        .filter(|t| !t.deleted && t.parent_id.as_deref() == Some(tid))
        .map(|t| t.id.clone())
        .collect();
    for cid in child_ids {
        if let Some(child) = store.tags.get_mut(&cid) {
            child.parent_id = None;
            child.updated_hlc = hlc.clone();
        }
    }
    // Tombstone assignments for deleted tag.
    for edges in store.assignments.values_mut() {
        if let Some(edge) = edges.get_mut(tid)
            && edge.assigned
        {
            edge.assigned = false;
            edge.updated_hlc = hlc.clone();
        }
    }
    save_store(session, &store)?;
    Ok(true)
}

pub fn get_item_tag_ids(
    session: &VaultSession,
    category: &str,
    row_id: &str,
) -> Result<Vec<String>, MobileError> {
    if session.is_duress {
        return Ok(Vec::new());
    }
    let sync_uuid = resolve_item_sync_uuid(session, category, row_id)?;
    let store = load_store(session)?;
    let Some(edges) = store.assignments.get(&sync_uuid) else {
        return Ok(Vec::new());
    };
    let mut ids: Vec<String> = edges
        .iter()
        .filter(|(tid, e)| e.assigned && store.tags.get(*tid).is_some_and(|t| !t.deleted))
        .map(|(tid, _)| tid.clone())
        .collect();
    ids.sort();
    Ok(ids)
}

pub fn set_item_tag_ids(
    session: &VaultSession,
    local_state: &LocalStateDb,
    category: &str,
    row_id: &str,
    tag_ids: &[String],
) -> Result<Vec<String>, MobileError> {
    let sync_uuid = resolve_item_sync_uuid(session, category, row_id)?;
    let mut store = load_store(session)?;
    let desired: HashSet<String> = tag_ids
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|tid| store.tags.get(tid).is_some_and(|t| !t.deleted))
        .collect();

    let hlc = next_hlc(local_state, None)?;
    let entry_map = store.assignments.entry(sync_uuid).or_default();

    // Tombstone removed tags
    let existing_keys: Vec<String> = entry_map.keys().cloned().collect();
    for k in existing_keys {
        if !desired.contains(&k)
            && let Some(edge) = entry_map.get_mut(&k)
            && edge.assigned
        {
            edge.assigned = false;
            edge.updated_hlc = hlc.clone();
        }
    }
    // Activate added tags
    for tid in &desired {
        let should_update = entry_map.get(tid).is_none_or(|e| !e.assigned);
        if should_update {
            entry_map.insert(
                tid.clone(),
                TagAssignmentEdge {
                    assigned: true,
                    updated_hlc: hlc.clone(),
                },
            );
        }
    }
    save_store(session, &store)?;
    let mut out: Vec<String> = desired.into_iter().collect();
    out.sort();
    Ok(out)
}

pub fn all_item_tags_map(session: &VaultSession) -> Result<Vec<ItemTagsEntryView>, MobileError> {
    if session.is_duress {
        return Ok(Vec::new());
    }
    let store = load_store(session)?;
    if store.assignments.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for cat in ["password", "note", "card", "identity"] {
        let Ok(flags) = load_sync_flags_map(&session.db, cat) else {
            continue;
        };
        for (row_id, (sync_uuid, _, _)) in flags {
            if let Some(edges) = store.assignments.get(&sync_uuid) {
                let mut active: Vec<String> = edges
                    .iter()
                    .filter(|(tid, e)| {
                        e.assigned && store.tags.get(*tid).is_some_and(|t| !t.deleted)
                    })
                    .map(|(tid, _)| tid.clone())
                    .collect();
                if !active.is_empty() {
                    active.sort();
                    out.push(ItemTagsEntryView {
                        category: cat.to_string(),
                        row_id,
                        tag_ids: active,
                    });
                }
            }
        }
    }
    Ok(out)
}

pub fn export_sync_envelope(session: &VaultSession) -> Result<String, MobileError> {
    let store = load_store(session)?;
    serde_json::to_string(&store).map_err(|e| MobileError::Internal {
        msg: format!("failed exporting tag envelope: {e}"),
    })
}

pub(crate) fn merge_tag_stores(local: &mut TagStore, remote: TagStore) -> (u32, u32) {
    let mut merged_tags = 0u32;
    let mut merged_edges = 0u32;
    for (tid, rtag) in remote.tags {
        let accept = match local.tags.get(&tid) {
            None => true,
            Some(ltag) => rtag.updated_hlc > ltag.updated_hlc,
        };
        if accept {
            local.tags.insert(tid, rtag);
            merged_tags += 1;
        }
    }
    for (uuid, redges) in remote.assignments {
        let ledges = local.assignments.entry(uuid).or_default();
        for (tid, redge) in redges {
            let accept = match ledges.get(&tid) {
                None => true,
                Some(ledge) => redge.updated_hlc > ledge.updated_hlc,
            };
            if accept {
                ledges.insert(tid, redge);
                merged_edges += 1;
            }
        }
    }
    (merged_tags, merged_edges)
}

pub fn merge_sync_envelope(
    session: &VaultSession,
    remote_json: &str,
) -> Result<TagsMergeResultView, MobileError> {
    let remote: TagStore =
        serde_json::from_str(remote_json).map_err(|e| MobileError::InvalidInput {
            msg: format!("invalid remote tag envelope JSON: {e}"),
        })?;
    let mut local = load_store(session)?;
    let (tags_merged, assignments_merged) = merge_tag_stores(&mut local, remote);
    save_store(session, &local)?;
    Ok(TagsMergeResultView {
        tags_merged,
        assignments_merged,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use apm_core::passwords::save_password;
    use tempfile::TempDir;

    #[test]
    fn tags_hierarchy_cycle_guard_and_crdt_lww_merge() {
        let dir = TempDir::new().unwrap();
        let cfg = crate::lifecycle_ops::config_for_profile(dir.path(), "default");
        cfg.paths.ensure_dirs().unwrap();
        let local = LocalStateDb::open(dir.path().join("local_state.db")).unwrap();
        let sess = VaultSession::create_new_mobile(&cfg, "M4st3r#Tags!2027").unwrap();
        let dev_id = local.get_or_create_device_id().unwrap();
        apm_core::sync_delta::migrate_db_to_v3_sync_schema(&sess.db, sess.dek(), &dev_id).unwrap();
        let pid =
            save_password(&sess.db, sess.dek(), "work.co", "me", "S3cr3t!", "", false).unwrap();

        let work = upsert_tag(&sess, &local, None, "Work", "#047857", None).unwrap();
        let sub = upsert_tag(
            &sess,
            &local,
            None,
            "Cloud",
            "#1D4ED8",
            Some(work.id.clone()),
        )
        .unwrap();
        // Cycle guard: Work cannot become child of Cloud.
        assert!(
            upsert_tag(
                &sess,
                &local,
                Some(work.id.clone()),
                "Work",
                "#047857",
                Some(sub.id.clone())
            )
            .is_err()
        );

        set_item_tag_ids(
            &sess,
            &local,
            "password",
            &pid.to_string(),
            std::slice::from_ref(&sub.id),
        )
        .unwrap();
        assert_eq!(
            get_item_tag_ids(&sess, "password", &pid.to_string()).unwrap(),
            vec![sub.id.clone()]
        );
        assert_eq!(all_item_tags_map(&sess).unwrap().len(), 1);

        // Concurrent LWW merge: newer remote rename wins, older tombstone loses.
        let mut remote_store: TagStore =
            serde_json::from_str(&export_sync_envelope(&sess).unwrap()).unwrap();
        remote_store.tags.get_mut(&work.id).unwrap().name = "Enterprise".into();
        remote_store.tags.get_mut(&work.id).unwrap().updated_hlc =
            "ffffffffffffffff:00000001:peer".into();
        let res =
            merge_sync_envelope(&sess, &serde_json::to_string(&remote_store).unwrap()).unwrap();
        assert!(res.tags_merged >= 1);
        assert!(
            list_tags(&sess)
                .unwrap()
                .iter()
                .any(|t| t.name == "Enterprise")
        );
    }
}
