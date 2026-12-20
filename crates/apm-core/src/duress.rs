//! Duress Password & Decoy Vault (`Doc 18`).
//!
//! Creates and manages an isolated `decoy.db` alongside the real vault with completely
//! independent Argon2id parameters, hybrid ML-KEM-1024/X25519 keys, and XChaCha20-Poly1305 DEK.
//! Never leaks duress state to callers expecting a normal vault session.

use std::fs::{self, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use apm_crypto::UnlockedVaultKeys;
use apm_crypto::kdf::{hash_master_password_argon2id, verify_argon2_phc};
use apm_crypto::memlock::random_bytes;

use crate::audit_log::append_sealed_audit_event;
use crate::auth::{VaultSession, load_or_create_pepper};
use crate::config::PathConfig;
use crate::db::Database;
use crate::error::{Result, VaultError};
use crate::notes::save_note;
use crate::password_utils::generate_password;
use crate::passwords::save_password;

/// Path to the optional plausible-deniability decoy SQLite database.
pub fn decoy_db_path(cfg: &PathConfig) -> PathBuf {
    cfg.data_dir.join("decoy.db")
}

/// Returns `true` when a decoy vault database currently exists on disk.
pub fn is_duress_configured(cfg: &PathConfig) -> bool {
    decoy_db_path(cfg).is_file()
}

/// Ensures `candidate_password` does not match an existing Duress Password before rotating
/// the real vault Master Password.
pub fn verify_password_differs_from_decoy(
    cfg: &PathConfig,
    candidate_password: &str,
) -> Result<()> {
    let path = decoy_db_path(cfg);
    if !path.is_file() {
        return Ok(());
    }
    let decoy_db = Database::open(path)?;
    if let Some((phc_bytes, _)) = decoy_db.get_master_password_hash()? {
        let phc = String::from_utf8_lossy(&phc_bytes);
        if verify_argon2_phc(candidate_password, &phc) {
            return Err(VaultError::Validation(
                "New master password must not match the configured Duress Password.".into(),
            ));
        }
    }
    Ok(())
}

fn wipe_and_remove_file(path: &Path) -> Result<()> {
    if !path.is_file() {
        return Ok(());
    }
    if let Ok(meta) = fs::metadata(path) {
        let len = meta.len() as usize;
        if len > 0
            && let Ok(mut f) = OpenOptions::new().write(true).open(path)
        {
            let mut chunk = vec![0u8; len.min(64 * 1024)];
            for pass in 0..2 {
                let _ = f.seek(SeekFrom::Start(0));
                let mut rem = len;
                while rem > 0 {
                    let take = rem.min(chunk.len());
                    if pass == 0 {
                        chunk[..take].fill(0);
                    } else if let Ok(rnd) = random_bytes::<64>() {
                        for out in chunk[..take].chunks_mut(64) {
                            let n = out.len();
                            out.copy_from_slice(&rnd[..n]);
                        }
                    }
                    let _ = f.write_all(&chunk[..take]);
                    rem -= take;
                }
                let _ = f.sync_all();
            }
        }
    }
    fs::remove_file(path)
        .map_err(|e| VaultError::Storage(format!("remove {}: {e}", path.display())))
}

fn remove_decoy_files(cfg: &PathConfig) -> Result<()> {
    let base = decoy_db_path(cfg);
    let wal = PathBuf::from(format!("{}-wal", base.display()));
    let shm = PathBuf::from(format!("{}-shm", base.display()));
    wipe_and_remove_file(&wal)?;
    wipe_and_remove_file(&shm)?;
    wipe_and_remove_file(&base)?;
    Ok(())
}

/// Configures (or replaces) the Duress Password & Decoy Vault after verifying the real
/// Master Password.
///
/// Covertly rejects any attempt made from inside an active duress session so an adversary
/// cannot detect or overwrite the decoy setup.
pub fn configure_duress_vault(
    cfg: &PathConfig,
    session: &VaultSession,
    current_password: &str,
    duress_password: &str,
    seed_realistic: bool,
) -> Result<()> {
    if session.is_duress {
        return Err(VaultError::Authentication(
            "Invalid current master password.".into(),
        ));
    }
    if !session.verify_master_password(current_password)? {
        return Err(VaultError::Authentication(
            "Invalid current master password.".into(),
        ));
    }
    if duress_password.trim().len() < 8 {
        return Err(VaultError::Validation(
            "Duress Password must be at least 8 characters long.".into(),
        ));
    }
    if duress_password == current_password || session.verify_master_password(duress_password)? {
        return Err(VaultError::Validation(
            "Duress Password must be distinct from your real Master Password.".into(),
        ));
    }

    let pepper = load_or_create_pepper(&cfg.pepper_file())?;
    remove_decoy_files(cfg)?;

    let (decoy_keys, decoy_sealed) = UnlockedVaultKeys::generate_new(duress_password, &pepper)?;
    let decoy_phc = hash_master_password_argon2id(duress_password)?;
    let decoy_salt = random_bytes::<32>()?;

    let init_res = (|| -> Result<Database> {
        let decoy_db = Database::open(decoy_db_path(cfg))?;
        decoy_db.save_master_password_hash(decoy_phc.as_bytes(), &decoy_salt)?;
        decoy_db.save_vault_keys(&decoy_sealed)?;
        if seed_realistic {
            seed_decoy_entries(&decoy_db, &decoy_keys.vault_dek)?;
        }
        Ok(decoy_db)
    })();
    let decoy_db = match init_res {
        Ok(db) => db,
        Err(e) => {
            // Remove half-initialized decoy DB so `is_duress_configured` stays accurate (`BUG-082`).
            let _ = remove_decoy_files(cfg);
            return Err(e);
        }
    };

    let _ = append_sealed_audit_event(
        &decoy_db,
        &decoy_keys.vault_dek,
        "VAULT_CREATED",
        "info",
        "Post-Quantum Vault initialized",
    );

    let _ = append_sealed_audit_event(
        &session.db,
        session.dek(),
        "DURESS_CONFIGURED",
        "info",
        &format!(
            "Duress Decoy Vault configured (seeded: {})",
            if seed_realistic { "yes" } else { "no" }
        ),
    );

    Ok(())
}

/// Removes the Decoy Vault after verifying the real Master Password.
pub fn disable_duress_vault(
    cfg: &PathConfig,
    session: &VaultSession,
    current_password: &str,
) -> Result<()> {
    if session.is_duress {
        return Err(VaultError::Authentication(
            "Invalid current master password.".into(),
        ));
    }
    if !session.verify_master_password(current_password)? {
        return Err(VaultError::Authentication(
            "Invalid current master password.".into(),
        ));
    }

    remove_decoy_files(cfg)?;

    let _ = append_sealed_audit_event(
        &session.db,
        session.dek(),
        "DURESS_DISABLED",
        "warn",
        "Duress Decoy Vault disabled and wiped",
    );

    Ok(())
}

fn seed_decoy_entries(db: &Database, dek: &[u8; 32]) -> Result<()> {
    let entries = [
        (
            "Proton Mail",
            "a.verma.personal@proton.me",
            "Primary personal inbox recovery contact",
        ),
        ("GitHub", "arjun-dev94", "Personal open-source repositories"),
        (
            "Amazon India",
            "arjun.verma94@gmail.com",
            "Everyday shopping orders & prime billing",
        ),
        (
            "HDFC NetBanking",
            "av940281",
            "Savings account portal - branch #0412",
        ),
        (
            "Spotify",
            "arjun.verma94@gmail.com",
            "Family music subscription",
        ),
    ];

    for (site, user, note) in entries {
        let pwd = generate_password(18, true, true, true, true)?;
        save_password(db, dek, site, user, &pwd, note, false)?;
    }

    save_note(
        db,
        dek,
        "Home Wi-Fi & Router",
        "Primary SSID: FiberHome_5G\nGuest SSID: FiberHome_Guest\nAdmin Panel: http://192.168.1.1",
        false,
    )?;
    save_note(
        db,
        dek,
        "Travel Checklist",
        "- Passport & boarding pass copy\n- Universal GaN charger + USB-C cable\n- Hotel booking confirmation PDF\n- Offline transit card",
        false,
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::VaultSession;
    use crate::config::{AppConfig, SecurityConfig};
    use crate::notes::list_note_summaries;
    use crate::passwords::list_password_summaries;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_cfg(tag: &str) -> AppConfig {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("nullkey_duress_{tag}_{nanos}"));
        let paths = PathConfig::from_base(&dir);
        paths.ensure_dirs().unwrap();
        AppConfig {
            security: SecurityConfig::default(),
            paths,
        }
    }

    #[test]
    fn duress_unlocks_isolated_decoy_without_leaking_real_data() {
        let cfg = temp_cfg("isolated");
        let real_pw = "RealVaultPass!2026#";
        let decoy_pw = "DecoySafePass!2026#";

        let session = VaultSession::create_new(&cfg, real_pw).unwrap();
        save_password(
            &session.db,
            session.dek(),
            "RealSecretCorp",
            "ceo@secret.org",
            "UltraTopSecret999!",
            "Real vault only",
            false,
        )
        .unwrap();

        // Duress password cannot match real password
        assert!(configure_duress_vault(&cfg.paths, &session, real_pw, real_pw, true).is_err());

        configure_duress_vault(&cfg.paths, &session, real_pw, decoy_pw, true).unwrap();
        assert!(is_duress_configured(&cfg.paths));

        // Rotating real password to match duress password must be rejected
        assert!(verify_password_differs_from_decoy(&cfg.paths, decoy_pw).is_err());
        drop(session);

        // Unlock with decoy password -> sees decoy samples, NOT RealSecretCorp
        let decoy_session = VaultSession::unlock(&cfg, decoy_pw).unwrap();
        assert!(decoy_session.is_duress);
        let decoy_sites = list_password_summaries(&decoy_session.db, decoy_session.dek()).unwrap();
        assert_eq!(decoy_sites.len(), 5);
        assert!(decoy_sites.iter().all(|s| s.website != "RealSecretCorp"));
        let decoy_notes = list_note_summaries(&decoy_session.db, decoy_session.dek()).unwrap();
        assert_eq!(decoy_notes.len(), 2);

        // Inside duress session, cannot disable or reconfigure real duress setup
        assert!(disable_duress_vault(&cfg.paths, &decoy_session, decoy_pw).is_err());
        drop(decoy_session);

        // Unlock with real password -> real data intact, is_duress == false
        let real_session = VaultSession::unlock(&cfg, real_pw).unwrap();
        assert!(!real_session.is_duress);
        let real_sites = list_password_summaries(&real_session.db, real_session.dek()).unwrap();
        assert_eq!(real_sites.len(), 1);
        assert_eq!(real_sites[0].website, "RealSecretCorp");

        disable_duress_vault(&cfg.paths, &real_session, real_pw).unwrap();
        assert!(!is_duress_configured(&cfg.paths));
        let _ = fs::remove_dir_all(&cfg.paths.base_dir);
    }
}
