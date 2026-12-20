//! Encrypted Document & SSH Key Locker (`Doc 22`).
//!
//! Stores metadata in SQLite `vault_files` encrypted with V3 XChaCha20-Poly1305 (`CTX_VAULT_FILE`)
//! and streams binary file payloads into owner-ACL-protected `<data_dir>/files/<uuid>.nkblob`
//! using 64 KiB `NKFILE1` chunks with index + `final:1` AAD + SHA-256 verification.

use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};

use apm_core::config::PathConfig;
use apm_core::db::Database;
use apm_core::fs_security::{replace_file_safely, restrict_file_to_owner};
use apm_crypto::aead::domains::CTX_VAULT_FILE;
use apm_crypto::aead::{decrypt_v3_field_b64, encrypt_v3_field_b64};
use apm_crypto::file_cipher::{
    DEFAULT_FILE_CHUNK_SIZE, NKFILE_HEADER_LEN, decode_nkfile_header, derive_vault_file_key,
    encode_nkfile_header, open_file_chunk, seal_file_chunk,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::error::{Result, ServiceError};
use crate::shredder::shred_file_securely;

pub const MAX_VAULT_FILE_BYTES: u64 = 50 * 1024 * 1024; // 50 MiB
pub const MAX_INLINE_PREVIEW_BYTES: u64 = 512 * 1024; // 512 KiB

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultFileSummary {
    pub id: String,
    pub filename: String,
    pub mime_hint: String,
    pub notes: String,
    pub plain_size_bytes: u64,
    pub chunk_count: u64,
    pub created_at: String,
    pub is_text_previewable: bool,
    pub ssh_enabled: bool,
    pub ssh_require_confirm: bool,
    pub ssh_pub_fingerprint: Option<String>,
    pub ssh_public_key: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultFileImportResult {
    pub file: VaultFileSummary,
    pub source_shredded: bool,
    pub shred_warning: Option<String>,
}

fn meta_aad(file_id: &str, field: &str) -> String {
    format!("vault_file:{file_id}:{field}")
}

fn sanitize_filename(raw: &str) -> String {
    let base = raw.trim().replace(['\\', '/', '\0'], "_");
    if base.is_empty() {
        return "untitled.bin".into();
    }
    if base.len() <= 180 {
        return base;
    }
    let mut end = 180;
    while end > 0 && !base.is_char_boundary(end) {
        end -= 1;
    }
    base[..end].to_string()
}

fn infer_mime_hint(path: &Path) -> String {
    match path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .as_deref()
    {
        Some("pem" | "key" | "pub" | "ppk") => "SSH / Private Key".into(),
        Some("pdf") => "PDF Document".into(),
        Some("png" | "jpg" | "jpeg" | "webp") => "Image Scan".into(),
        Some("txt" | "md" | "json" | "asc" | "gpg" | "csv") => "Text / Recovery".into(),
        Some(ext) if !ext.is_empty() => format!(".{} File", ext.to_ascii_uppercase()),
        _ => "Encrypted File".into(),
    }
}

fn resolve_blob_path(paths: &PathConfig, blob_rel_path: &str) -> PathBuf {
    let file_only = Path::new(blob_rel_path)
        .file_name()
        .map(|f| f.to_os_string())
        .unwrap_or_default();
    paths.files_dir().join(file_only)
}

pub fn list_vault_files(db: &Database, vault_dek: &[u8; 32]) -> Result<Vec<VaultFileSummary>> {
    let rows = db.list_vault_file_rows()?;
    let mut out = Vec::new();
    for row in rows {
        let filename = decrypt_v3_field_b64(
            &row.enc_filename,
            vault_dek,
            CTX_VAULT_FILE,
            meta_aad(&row.id, "filename").as_bytes(),
        )
        .map(|z| z.to_string())
        .unwrap_or_else(|_| "<Encrypted Filename>".into());
        let mime_hint = decrypt_v3_field_b64(
            &row.enc_mime_hint,
            vault_dek,
            CTX_VAULT_FILE,
            meta_aad(&row.id, "mime").as_bytes(),
        )
        .map(|z| z.to_string())
        .unwrap_or_else(|_| "File".into());
        let notes = decrypt_v3_field_b64(
            &row.enc_notes,
            vault_dek,
            CTX_VAULT_FILE,
            meta_aad(&row.id, "notes").as_bytes(),
        )
        .map(|z| z.to_string())
        .unwrap_or_default();

        let size = u64::try_from(row.plain_size_bytes).unwrap_or(0);
        let chunk_count = u64::try_from(row.chunk_count).unwrap_or(0);
        out.push(VaultFileSummary {
            id: row.id,
            filename,
            mime_hint,
            notes,
            plain_size_bytes: size,
            chunk_count,
            created_at: row.created_at,
            is_text_previewable: size <= MAX_INLINE_PREVIEW_BYTES,
            ssh_enabled: row.ssh_enabled,
            ssh_require_confirm: row.ssh_require_confirm,
            ssh_pub_fingerprint: row.ssh_pub_fingerprint,
            ssh_public_key: row.ssh_public_key,
        });
    }
    Ok(out)
}

pub fn import_vault_file(
    db: &Database,
    paths: &PathConfig,
    vault_dek: &[u8; 32],
    source_path: &Path,
    notes: &str,
    shred_source: bool,
) -> Result<VaultFileImportResult> {
    let meta = fs::symlink_metadata(source_path)
        .map_err(|e| ServiceError::Export(format!("Cannot open {}: {e}", source_path.display())))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(ServiceError::Export(
            "Only regular files can be locked in Vault Files (symlinks & directories refused)."
                .into(),
        ));
    }
    let plain_size = meta.len();
    if plain_size > MAX_VAULT_FILE_BYTES {
        return Err(ServiceError::Export(format!(
            "File size ({:.1} MiB) exceeds the 50 MiB Vault File Locker limit.",
            plain_size as f64 / (1024.0 * 1024.0)
        )));
    }

    let orig_name = source_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("document.bin");
    let clean_name = sanitize_filename(orig_name);
    let mime_hint = infer_mime_hint(source_path);

    paths.ensure_dirs().map_err(ServiceError::from)?;
    let file_id = Uuid::new_v4().to_string();
    let blob_rel = format!("files/{file_id}.nkblob");
    let blob_path = paths.files_dir().join(format!("{file_id}.nkblob"));
    let part_path = paths.files_dir().join(format!("{file_id}.nkpart"));

    let file_key = derive_vault_file_key(vault_dek, &file_id)?;

    let (chunk_count, actual_plain_bytes, sha256_hex) = {
        #[cfg(windows)]
        let opened_file = {
            use std::os::windows::fs::OpenOptionsExt;
            const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
            OpenOptions::new()
                .read(true)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
                .open(source_path)?
        };
        #[cfg(unix)]
        let opened_file = {
            use std::os::unix::fs::OpenOptionsExt;
            const O_NOFOLLOW: i32 = 0x0002_0000;
            OpenOptions::new()
                .read(true)
                .custom_flags(O_NOFOLLOW)
                .open(source_path)?
        };
        #[cfg(not(any(windows, unix)))]
        let opened_file = File::open(source_path)?;

        let opened_meta = opened_file.metadata()?;
        if opened_meta.file_type().is_symlink() || !opened_meta.is_file() {
            return Err(ServiceError::Export(
                "Only regular files can be locked in Vault Files (symlinks & directories refused)."
                    .into(),
            ));
        }
        if opened_meta.len() > MAX_VAULT_FILE_BYTES {
            return Err(ServiceError::Export(
                "File size exceeds the 50 MiB Vault File Locker limit.".into(),
            ));
        }
        let mut reader = BufReader::new(opened_file);
        let part_file = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&part_path)?;
        let _ = restrict_file_to_owner(&part_path);
        let mut writer = BufWriter::new(part_file);

        let header = encode_nkfile_header(DEFAULT_FILE_CHUNK_SIZE as u32);
        writer.write_all(&header)?;

        let mut hasher = Sha256::new();
        let mut cur_buf = Zeroizing::new(vec![0u8; DEFAULT_FILE_CHUNK_SIZE]);
        let mut next_buf = Zeroizing::new(vec![0u8; DEFAULT_FILE_CHUNK_SIZE]);

        let mut cur_len = read_full_or_eof(&mut reader, &mut cur_buf)?;
        let mut chunk_idx: u64 = 0;
        let mut actual_plain_bytes: u64 = cur_len as u64;
        if actual_plain_bytes > MAX_VAULT_FILE_BYTES {
            return Err(ServiceError::Export(
                "File grew past the 50 MiB Vault File Locker limit during import.".into(),
            ));
        }

        loop {
            let next_len = if cur_len == 0 {
                0
            } else {
                read_full_or_eof(&mut reader, &mut next_buf)?
            };
            actual_plain_bytes = actual_plain_bytes.saturating_add(next_len as u64);
            if actual_plain_bytes > MAX_VAULT_FILE_BYTES {
                return Err(ServiceError::Export(
                    "File grew past the 50 MiB Vault File Locker limit during import.".into(),
                ));
            }
            let is_final = next_len == 0;
            let slice = &cur_buf[..cur_len];
            hasher.update(slice);
            let framed = seal_file_chunk(&file_key, &file_id, chunk_idx, is_final, slice)?;
            writer.write_all(&framed)?;
            chunk_idx += 1;

            if is_final {
                break;
            }
            cur_buf[..next_len].copy_from_slice(&next_buf[..next_len]);
            cur_len = next_len;
        }
        writer.flush()?;
        (
            chunk_idx,
            actual_plain_bytes,
            hex::encode(hasher.finalize()),
        )
    };

    if let Err(e) = fs::rename(&part_path, &blob_path) {
        let _ = fs::remove_file(&part_path);
        return Err(ServiceError::Io(e));
    }
    let _ = restrict_file_to_owner(&blob_path);

    let enc_filename = encrypt_v3_field_b64(
        &clean_name,
        vault_dek,
        CTX_VAULT_FILE,
        meta_aad(&file_id, "filename").as_bytes(),
    )?;
    let enc_mime = encrypt_v3_field_b64(
        &mime_hint,
        vault_dek,
        CTX_VAULT_FILE,
        meta_aad(&file_id, "mime").as_bytes(),
    )?;
    let enc_notes = encrypt_v3_field_b64(
        notes.trim(),
        vault_dek,
        CTX_VAULT_FILE,
        meta_aad(&file_id, "notes").as_bytes(),
    )?;
    let enc_sha256 = encrypt_v3_field_b64(
        &sha256_hex,
        vault_dek,
        CTX_VAULT_FILE,
        meta_aad(&file_id, "sha256").as_bytes(),
    )?;

    let insert_res: Result<()> = db
        .insert_vault_file(
            &file_id,
            &enc_filename,
            &enc_mime,
            &enc_notes,
            actual_plain_bytes as i64,
            chunk_count as i64,
            &enc_sha256,
            &blob_rel,
        )
        .map_err(ServiceError::from);

    if let Err(e) = insert_res {
        let _ = fs::remove_file(&blob_path);
        return Err(e);
    }

    let (source_shredded, shred_warning) = if shred_source {
        match shred_file_securely(source_path) {
            Ok(()) => (true, None),
            Err(err) => (false, Some(err.to_string())),
        }
    } else {
        (false, None)
    };

    let summary = list_vault_files(db, vault_dek)?
        .into_iter()
        .find(|f| f.id == file_id)
        .ok_or_else(|| ServiceError::Export("vault file missing after insert".into()))?;

    Ok(VaultFileImportResult {
        file: summary,
        source_shredded,
        shred_warning,
    })
}

fn read_full_or_eof(reader: &mut impl Read, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut filled = 0;
    while filled < buf.len() {
        let n = reader.read(&mut buf[filled..])?;
        if n == 0 {
            break;
        }
        filled += n;
    }
    Ok(filled)
}

struct StoredBlobMeta {
    plain_size_bytes: u64,
    chunk_count: u64,
    expected_sha256: String,
    blob_path: PathBuf,
    filename: String,
}

fn load_blob_meta(
    db: &Database,
    paths: &PathConfig,
    vault_dek: &[u8; 32],
    file_id: &str,
) -> Result<StoredBlobMeta> {
    let row = db
        .get_vault_file_row(file_id)?
        .ok_or_else(|| ServiceError::Export(format!("Vault file '{file_id}' not found.")))?;
    let expected_sha256 = decrypt_v3_field_b64(
        &row.sha256_enc,
        vault_dek,
        CTX_VAULT_FILE,
        meta_aad(file_id, "sha256").as_bytes(),
    )?
    .to_string();
    let filename = decrypt_v3_field_b64(
        &row.enc_filename,
        vault_dek,
        CTX_VAULT_FILE,
        meta_aad(file_id, "filename").as_bytes(),
    )?
    .to_string();

    Ok(StoredBlobMeta {
        plain_size_bytes: u64::try_from(row.plain_size_bytes).unwrap_or(0),
        chunk_count: u64::try_from(row.chunk_count).unwrap_or(0),
        expected_sha256,
        blob_path: resolve_blob_path(paths, &row.blob_rel_path),
        filename,
    })
}

fn stream_decrypt_blob(
    blob_path: &Path,
    vault_dek: &[u8; 32],
    file_id: &str,
    expected_chunks: u64,
    expected_sha256: &str,
    mut sink: impl Write,
) -> Result<()> {
    let mut reader = BufReader::new(File::open(blob_path).map_err(|e| {
        ServiceError::Export(format!(
            "Encrypted vault blob missing ({}): {e}",
            blob_path.display()
        ))
    })?);

    let mut hdr = [0u8; NKFILE_HEADER_LEN];
    reader.read_exact(&mut hdr)?;
    let max_chunk_plain = decode_nkfile_header(&hdr)?;

    let file_key = derive_vault_file_key(vault_dek, file_id)?;
    let mut hasher = Sha256::new();
    let mut seen_chunks: u64 = 0;

    loop {
        if reader.fill_buf()?.is_empty() {
            break;
        }
        let mut nonce = [0u8; 24];
        reader.read_exact(&mut nonce).map_err(|_| {
            ServiceError::Export("Corrupted vault blob: truncated chunk nonce.".into())
        })?;

        let mut len_buf = [0u8; 4];
        reader.read_exact(&mut len_buf).map_err(|_| {
            ServiceError::Export("Corrupted vault blob: truncated chunk length.".into())
        })?;
        let ct_len = u32::from_le_bytes(len_buf) as usize;
        if ct_len < 16 || ct_len > max_chunk_plain + 16 {
            return Err(ServiceError::Export(
                "Corrupted vault blob: invalid chunk frame length.".into(),
            ));
        }

        let mut ct = vec![0u8; ct_len];
        reader.read_exact(&mut ct).map_err(|_| {
            ServiceError::Export("Corrupted vault blob: truncated chunk ciphertext.".into())
        })?;

        let is_final = reader.fill_buf()?.is_empty();
        let pt = open_file_chunk(&file_key, file_id, seen_chunks, is_final, &nonce, &ct)?;
        hasher.update(&*pt);
        sink.write_all(&pt)?;
        seen_chunks += 1;

        if is_final {
            break;
        }
    }

    if seen_chunks == 0 || seen_chunks != expected_chunks {
        return Err(ServiceError::Export(
            "Corrupted vault blob: chunk count mismatch.".into(),
        ));
    }

    let actual_sha = hex::encode(hasher.finalize());
    if !apm_crypto::kdf::constant_time_eq(actual_sha.as_bytes(), expected_sha256.as_bytes()) {
        return Err(ServiceError::Export(
            "Vault file SHA-256 verification failed.".into(),
        ));
    }

    Ok(())
}

/// Decrypts a vault file into an in-memory UTF-8 `String` (`<= 512 KiB`) without creating temp files.
pub fn preview_vault_file_text(
    db: &Database,
    paths: &PathConfig,
    vault_dek: &[u8; 32],
    file_id: &str,
) -> Result<Zeroizing<String>> {
    let meta = load_blob_meta(db, paths, vault_dek, file_id)?;
    if meta.plain_size_bytes > MAX_INLINE_PREVIEW_BYTES {
        return Err(ServiceError::Export(format!(
            "File '{}' exceeds 512 KiB inline preview limit — use 'Decrypt & Save As' instead.",
            meta.filename
        )));
    }
    let mut mem = Zeroizing::new(Vec::with_capacity(meta.plain_size_bytes as usize));
    stream_decrypt_blob(
        &meta.blob_path,
        vault_dek,
        file_id,
        meta.chunk_count,
        &meta.expected_sha256,
        &mut *mem,
    )?;
    let text = String::from_utf8(mem.to_vec()).map_err(|_| {
        ServiceError::Export(
            "Binary file cannot be previewed as UTF-8 text — use 'Decrypt & Save As'.".into(),
        )
    })?;
    Ok(Zeroizing::new(text))
}

/// Decrypts a small vault file (`<= 512 KiB`) directly into `Zeroizing<Vec<u8>>` for in-memory
/// services such as the Built-In SSH Agent (`Spec 29B`), without touching temporary files.
pub fn decrypt_vault_file_bytes_in_memory(
    db: &Database,
    paths: &PathConfig,
    vault_dek: &[u8; 32],
    file_id: &str,
) -> Result<(String, Zeroizing<Vec<u8>>)> {
    let meta = load_blob_meta(db, paths, vault_dek, file_id)?;
    if meta.plain_size_bytes > MAX_INLINE_PREVIEW_BYTES {
        return Err(ServiceError::Export(format!(
            "File '{}' exceeds {} byte in-memory decryption limit.",
            meta.filename, MAX_INLINE_PREVIEW_BYTES
        )));
    }
    let mut mem = Zeroizing::new(Vec::with_capacity(meta.plain_size_bytes as usize));
    stream_decrypt_blob(
        &meta.blob_path,
        vault_dek,
        file_id,
        meta.chunk_count,
        &meta.expected_sha256,
        &mut *mem,
    )?;
    Ok((meta.filename, mem))
}

/// Stream-decrypts a vault file atomically via a `.nkpart` staging file and renames only after
/// full AEAD + SHA-256 verification succeeds. On tamper/failure, `.nkpart` is deleted cleanly.
pub fn export_vault_file_decrypted(
    db: &Database,
    paths: &PathConfig,
    vault_dek: &[u8; 32],
    file_id: &str,
    dest_path: &Path,
) -> Result<String> {
    let meta = load_blob_meta(db, paths, vault_dek, file_id)?;
    let parent = dest_path.parent().filter(|p| !p.as_os_str().is_empty());
    if let Some(p) = parent {
        fs::create_dir_all(p)?;
    }

    let part_name = format!(
        "{}.{}.nkpart",
        dest_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("export"),
        Uuid::new_v4()
    );
    let part_path = dest_path.with_file_name(part_name);

    let res: Result<()> = (|| {
        let part_file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&part_path)?;
        let _ = restrict_file_to_owner(&part_path);
        let mut writer = BufWriter::new(part_file);
        stream_decrypt_blob(
            &meta.blob_path,
            vault_dek,
            file_id,
            meta.chunk_count,
            &meta.expected_sha256,
            &mut writer,
        )?;
        writer.flush()?;
        Ok(())
    })();

    if let Err(e) = res {
        let _ = fs::remove_file(&part_path);
        return Err(e);
    }

    replace_file_safely(&part_path, dest_path)?;
    Ok(meta.filename)
}

/// Deletes a locked file record from SQLite and removes its encrypted `.nkblob` from disk.
pub fn delete_vault_file(db: &Database, paths: &PathConfig, file_id: &str) -> Result<bool> {
    let rel = db.delete_vault_file_row(file_id)?;

    if let Some(rel_path) = rel {
        let blob_path = resolve_blob_path(paths, &rel_path);
        if blob_path.exists() {
            let _ = fs::remove_file(blob_path);
        }
        Ok(true)
    } else {
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn setup() -> (TempDir, Database, PathConfig, [u8; 32]) {
        let dir = TempDir::new().unwrap();
        let paths = PathConfig::from_base(dir.path());
        paths.ensure_dirs().unwrap();
        let db = Database::open(paths.db_path()).unwrap();
        db.ensure_v3_schema_columns().unwrap();
        let dek = [42u8; 32];
        (dir, db, paths, dek)
    }

    #[test]
    fn import_preview_export_and_delete_roundtrip() {
        let (dir, db, paths, dek) = setup();
        let src = dir.path().join("id_ed25519.pem");
        let ssh_key = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjE=\n-----END OPENSSH PRIVATE KEY-----\n";
        fs::write(&src, ssh_key).unwrap();

        let res = import_vault_file(&db, &paths, &dek, &src, "prod server ssh", true).unwrap();
        assert!(res.source_shredded);
        assert!(!src.exists());
        assert!(res.file.is_text_previewable);
        assert_eq!(res.file.filename, "id_ed25519.pem");

        let list = list_vault_files(&db, &dek).unwrap();
        assert_eq!(list.len(), 1);

        let preview = preview_vault_file_text(&db, &paths, &dek, &res.file.id).unwrap();
        assert_eq!(preview.as_str(), ssh_key);

        let dest = dir.path().join("restored_id_ed25519.pem");
        export_vault_file_decrypted(&db, &paths, &dek, &res.file.id, &dest).unwrap();
        assert_eq!(fs::read_to_string(&dest).unwrap(), ssh_key);

        let blob = paths.files_dir().join(format!("{}.nkblob", res.file.id));
        assert!(blob.exists());
        assert!(delete_vault_file(&db, &paths, &res.file.id).unwrap());
        assert!(!blob.exists());
        assert!(list_vault_files(&db, &dek).unwrap().is_empty());
    }

    #[test]
    fn rejects_chunk_truncation_reordering_and_bit_flip_without_creating_output() {
        let (dir, db, paths, dek) = setup();
        // > 2 chunks (140 KiB) so multi-chunk reordering & final:1 truncation are both exercised
        let src = dir.path().join("recovery.bin");
        let payload: Vec<u8> = (0..(140 * 1024)).map(|i| (i % 251) as u8).collect();
        fs::write(&src, &payload).unwrap();

        let imported = import_vault_file(&db, &paths, &dek, &src, "multi-chunk", false).unwrap();
        assert_eq!(imported.file.chunk_count, 3);
        let blob_path = paths
            .files_dir()
            .join(format!("{}.nkblob", imported.file.id));
        let orig_bytes = fs::read(&blob_path).unwrap();

        // 1. Flip 1 byte near payload middle -> must fail & never write dest
        let mut flipped = orig_bytes.clone();
        let mid = flipped.len() / 2;
        flipped[mid] ^= 0x55;
        fs::write(&blob_path, &flipped).unwrap();
        let out1 = dir.path().join("out_flipped.bin");
        assert!(export_vault_file_decrypted(&db, &paths, &dek, &imported.file.id, &out1).is_err());
        assert!(!out1.exists());

        // 2. Truncate final chunk cleanly at chunk boundary -> middle chunk fails final:1 AAD!
        let c0_len = u32::from_le_bytes(orig_bytes[40..44].try_into().unwrap()) as usize;
        let trunc_at = NKFILE_HEADER_LEN + 24 + 4 + c0_len;
        fs::write(&blob_path, &orig_bytes[..trunc_at]).unwrap();
        let out2 = dir.path().join("out_trunc.bin");
        assert!(export_vault_file_decrypted(&db, &paths, &dek, &imported.file.id, &out2).is_err());
        assert!(!out2.exists());

        // 3. Swap chunk 0 and chunk 1 -> fails chunk:idx AAD!
        let c1_start = trunc_at;
        let c1_len =
            u32::from_le_bytes(orig_bytes[c1_start + 24..c1_start + 28].try_into().unwrap())
                as usize;
        let c2_start = c1_start + 24 + 4 + c1_len;
        let mut swapped = Vec::with_capacity(orig_bytes.len());
        swapped.extend_from_slice(&orig_bytes[..NKFILE_HEADER_LEN]);
        swapped.extend_from_slice(&orig_bytes[c1_start..c2_start]);
        swapped.extend_from_slice(&orig_bytes[NKFILE_HEADER_LEN..c1_start]);
        swapped.extend_from_slice(&orig_bytes[c2_start..]);
        fs::write(&blob_path, &swapped).unwrap();
        let out3 = dir.path().join("out_swap.bin");
        assert!(export_vault_file_decrypted(&db, &paths, &dek, &imported.file.id, &out3).is_err());
        assert!(!out3.exists());
    }

    #[test]
    fn sanitizes_multibyte_long_filename_at_char_boundary_without_panic() {
        let (dir, db, paths, dek) = setup();
        // 121 ASCII bytes + 16x 4-byte emoji = 185 UTF-8 bytes; byte 180 lands mid-codepoint (177..181),
        // while UTF-16 character length is only 141 chars (well under Windows MAX_PATH).
        let base_name = format!("{}{}.txt", "a".repeat(121), "\u{1F510}".repeat(16));
        let sanitized = sanitize_filename(&base_name);
        assert!(sanitized.len() <= 180);

        let src = dir.path().join(&base_name);
        fs::write(&src, b"multibyte-filename-payload").unwrap();
        let imported = import_vault_file(&db, &paths, &dek, &src, "unicode", false).unwrap();
        assert!(imported.file.filename.len() <= 180);
    }
}
