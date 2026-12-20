//! Secure multi-pass file shredder (`Doc 20` / `Doc 22`).
//!
//! Overwrites regular non-system files with zeros then OS CSPRNG random bytes, fsyncs each pass,
//! scrambles the filename before unlinking, and refuses symlinks or critical database/binary types.

use std::fs::{self, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::path::Path;

use apm_crypto::memlock::random_bytes;

use crate::error::{Result, ServiceError};

const BLOCKED_EXTENSIONS: &[&str] = &["db", "db-wal", "db-shm", "key", "exe", "dll", "sys"];

pub fn shred_file_securely(path: &Path) -> Result<()> {
    let meta = fs::symlink_metadata(path).map_err(|e| {
        ServiceError::Export(format!(
            "Cannot access file {} to shred: {e}",
            path.display()
        ))
    })?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(ServiceError::Export(
            "Secure shredder only supports regular files (symlinks and folders refused).".into(),
        ));
    }

    if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
        let lower = ext.to_ascii_lowercase();
        if BLOCKED_EXTENSIONS.contains(&lower.as_str()) {
            return Err(ServiceError::Export(format!(
                "Refusing to shred protected file type '.{lower}'."
            )));
        }
    }

    // Clear read-only attribute if set so key/recovery files can still be overwritten & deleted (`BUG-059`).
    let mut perms = meta.permissions();
    if perms.readonly() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            perms.set_mode(0o600);
        }
        #[cfg(not(unix))]
        #[allow(clippy::permissions_set_readonly_false)]
        {
            perms.set_readonly(false);
        }
        fs::set_permissions(path, perms)?;
    }

    let len = meta.len();
    {
        let mut opts = OpenOptions::new();
        opts.write(true);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
            opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            const O_NOFOLLOW: i32 = 0o400_000;
            opts.custom_flags(O_NOFOLLOW);
        }
        let mut file = opts.open(path)?;
        let opened_meta = file.metadata()?;
        if opened_meta.file_type().is_symlink() || !opened_meta.is_file() {
            return Err(ServiceError::Export(
                "Secure shredder aborted: target changed to non-regular file or symlink.".into(),
            ));
        }
        let chunk_size = 64 * 1024usize;

        // Pass 1: zero-fill
        let zeros = vec![0u8; chunk_size];
        let mut remaining = len;
        file.seek(SeekFrom::Start(0))?;
        while remaining > 0 {
            let n = remaining.min(chunk_size as u64) as usize;
            file.write_all(&zeros[..n])?;
            remaining -= n as u64;
        }
        file.sync_all()?;

        // Pass 2: CSPRNG random overwrite
        file.seek(SeekFrom::Start(0))?;
        let mut remaining = len;
        while remaining > 0 {
            let rand_block = random_bytes::<4096>()?;
            let n = remaining.min(rand_block.len() as u64) as usize;
            file.write_all(&rand_block[..n])?;
            remaining -= n as u64;
        }
        file.sync_all()?;
    }

    // Rename to scrub directory filename entry before unlinking
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let rand_name = format!(".nkshred_{}.tmp", uuid::Uuid::new_v4());
    let temp_target = parent.join(rand_name);
    if fs::rename(path, &temp_target).is_ok() {
        fs::remove_file(&temp_target)?;
    } else {
        fs::remove_file(path)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn shreds_csv_and_refuses_protected_extensions() {
        let dir = TempDir::new().unwrap();
        let csv_path = dir.path().join("chrome_export.csv");
        fs::write(
            &csv_path,
            b"name,url,username,password\nSite,https://a.com,u,Secret123",
        )
        .unwrap();
        shred_file_securely(&csv_path).unwrap();
        assert!(!csv_path.exists());

        let db_path = dir.path().join("passwords.db");
        fs::write(&db_path, b"sqlite").unwrap();
        assert!(shred_file_securely(&db_path).is_err());
        assert!(db_path.exists());
    }

    #[test]
    fn shreds_readonly_sensitive_file_cleanly() {
        let dir = TempDir::new().unwrap();
        let ro_csv = dir.path().join("readonly_export.csv");
        fs::write(
            &ro_csv,
            b"name,url,username,password\nSite,https://a.com,u,Secret123",
        )
        .unwrap();
        let mut perms = fs::metadata(&ro_csv).unwrap().permissions();
        perms.set_readonly(true);
        fs::set_permissions(&ro_csv, perms).unwrap();

        shred_file_securely(&ro_csv).unwrap();
        assert!(!ro_csv.exists());
    }
}
