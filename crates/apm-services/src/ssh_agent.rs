//! Built-in Encrypted SSH Agent (`Spec 29 Part B`).
//!
//! Serves `Ed25519` and `RSA` private keys stored inside NullKey's encrypted `file_locker`
//! over a user-scoped Windows Named Pipe (`\\.\pipe\openssh-ssh-agent` or fallback
//! `\\.\pipe\nullkey-ssh-agent`). Private key material stays exclusively inside `Zeroizing`
//! RAM buffers while the vault is unlocked and is dropped/zeroized immediately on lock.

#[cfg(windows)]
#[allow(unsafe_code)]
mod win32_pipe_acl {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStringExt;
    use std::ptr;

    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, HLOCAL, LocalFree};
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
        SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::{
        GetTokenInformation, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER,
        TokenUser,
    };
    use windows_sys::Win32::System::Pipes::GetNamedPipeClientProcessId;
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, OpenProcess, OpenProcessToken, PROCESS_NAME_WIN32,
        PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
    };

    struct HandleGuard(HANDLE);
    impl Drop for HandleGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: Handle was opened by Win32 OpenProcessToken / OpenProcess and is owned here.
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    pub struct OwnerSecurityDescriptor {
        sd: PSECURITY_DESCRIPTOR,
    }

    // SAFETY: The underlying Win32 self-relative security descriptor buffer allocated by
    // ConvertStringSecurityDescriptorToSecurityDescriptorW is immutable after construction and
    // freed with LocalFree on Drop.
    unsafe impl Send for OwnerSecurityDescriptor {}
    // SAFETY: Immutable buffer freed only on Drop.
    unsafe impl Sync for OwnerSecurityDescriptor {}

    impl OwnerSecurityDescriptor {
        pub fn for_current_user() -> Result<Self, String> {
            let sid_string = current_user_sid_string()?;
            let sddl = format!("D:(A;;GA;;;{sid_string})");
            let mut sddl_wide: Vec<u16> = sddl.encode_utf16().chain(std::iter::once(0)).collect();
            let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
            // SAFETY: sddl_wide is NUL-terminated UTF-16; sd receives an owned LocalAlloc buffer.
            let ok = unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    sddl_wide.as_mut_ptr(),
                    SDDL_REVISION_1,
                    &mut sd,
                    ptr::null_mut(),
                )
            };
            if ok == 0 || sd.is_null() {
                return Err(format!(
                    "ConvertStringSecurityDescriptorToSecurityDescriptorW failed: {}",
                    std::io::Error::last_os_error()
                ));
            }
            Ok(Self { sd })
        }

        pub fn security_attributes(&self) -> SECURITY_ATTRIBUTES {
            SECURITY_ATTRIBUTES {
                nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: self.sd,
                bInheritHandle: 0,
            }
        }
    }

    impl Drop for OwnerSecurityDescriptor {
        fn drop(&mut self) {
            if !self.sd.is_null() {
                // SAFETY: `self.sd` was allocated by ConvertStringSecurityDescriptorToSecurityDescriptorW.
                unsafe {
                    LocalFree(self.sd as HLOCAL);
                }
            }
        }
    }

    fn current_user_sid_string() -> Result<String, String> {
        let mut token: HANDLE = ptr::null_mut();
        // SAFETY: Current process pseudo-handle requires no close; `token` receives owned handle.
        let opened = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) };
        if opened == 0 || token.is_null() {
            return Err(format!(
                "OpenProcessToken failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        let _token_guard = HandleGuard(token);

        let mut needed: u32 = 0;
        // SAFETY: Query buffer size first with null buffer and zero length.
        unsafe {
            GetTokenInformation(token, TokenUser, ptr::null_mut(), 0, &mut needed);
        }
        if needed == 0 {
            return Err(format!(
                "GetTokenInformation size query failed: {}",
                std::io::Error::last_os_error()
            ));
        }

        let mut buf = vec![0u8; needed as usize];
        // SAFETY: `buf` is at least `needed` bytes aligned for u8; TOKEN_USER lives at buf.as_ptr().
        let ok = unsafe {
            GetTokenInformation(
                token,
                TokenUser,
                buf.as_mut_ptr() as *mut c_void,
                needed,
                &mut needed,
            )
        };
        if ok == 0 {
            return Err(format!(
                "GetTokenInformation failed: {}",
                std::io::Error::last_os_error()
            ));
        }

        #[allow(clippy::cast_ptr_alignment)]
        // SAFETY: `GetTokenInformation(TokenUser)` initializes a valid `TOKEN_USER` struct at offset 0.
        let token_user = unsafe { &*(buf.as_ptr() as *const TOKEN_USER) };
        let mut wide_sid: *mut u16 = ptr::null_mut();
        // SAFETY: `token_user.User.Sid` points inside `buf` and remains valid for this call.
        let converted = unsafe { ConvertSidToStringSidW(token_user.User.Sid, &mut wide_sid) };
        if converted == 0 || wide_sid.is_null() {
            return Err(format!(
                "ConvertSidToStringSidW failed: {}",
                std::io::Error::last_os_error()
            ));
        }

        // SAFETY: `wide_sid` is a NUL-terminated UTF-16 string allocated by ConvertSidToStringSidW.
        let result = unsafe {
            let mut len = 0usize;
            while *wide_sid.add(len) != 0 {
                len += 1;
            }
            let slice = std::slice::from_raw_parts(wide_sid, len);
            let s = std::ffi::OsString::from_wide(slice)
                .to_string_lossy()
                .into_owned();
            LocalFree(wide_sid as HLOCAL);
            s
        };
        Ok(result)
    }

    pub fn lookup_pipe_client_process(raw_handle: HANDLE) -> (Option<u32>, Option<String>) {
        let mut pid: u32 = 0;
        // SAFETY: `raw_handle` comes from an active named pipe server instance while connected.
        let ok = unsafe { GetNamedPipeClientProcessId(raw_handle, &mut pid) };
        if ok == 0 || pid == 0 {
            return (None, None);
        }

        // SAFETY: Query process image name using limited read-only permission.
        let proc_handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if proc_handle.is_null() {
            return (Some(pid), None);
        }
        let _proc_guard = HandleGuard(proc_handle);

        let mut buf = vec![0u16; 520];
        let mut len = buf.len() as u32;
        // SAFETY: `buf` has space for `len` UTF-16 code units; `len` receives actual length.
        let got = unsafe {
            QueryFullProcessImageNameW(proc_handle, PROCESS_NAME_WIN32, buf.as_mut_ptr(), &mut len)
        };
        if got == 0 || len == 0 {
            return (Some(pid), None);
        }
        let full = std::ffi::OsString::from_wide(&buf[..len as usize])
            .to_string_lossy()
            .into_owned();
        let name = std::path::Path::new(&full)
            .file_name()
            .and_then(|s| s.to_str())
            .map(ToString::to_string)
            .unwrap_or(full);
        (Some(pid), Some(name))
    }
}

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use apm_core::config::PathConfig;
use apm_core::db::Database;
use apm_crypto::memlock::constant_time_eq;
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use ed25519_dalek::{Signer as EdSigner, SigningKey as EdSigningKey};
use rsa::pkcs1::DecodeRsaPrivateKey;
use rsa::pkcs1v15::SigningKey as RsaSigningKey;
use rsa::pkcs8::{DecodePrivateKey, EncodePrivateKey, ObjectIdentifier, PrivateKeyInfoRef};
use rsa::signature::{SignatureEncoding, Signer as RsaSigner};
use rsa::{BoxedUint, PrivateKey as RsaPrivateKey};
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha512};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{RwLock, watch};
use zeroize::Zeroizing;

use crate::error::{Result, ServiceError};
use crate::file_locker::decrypt_vault_file_bytes_in_memory;

/// Primary OpenSSH-for-Windows named pipe path honored automatically by Windows `ssh.exe` / `git.exe`.
pub const OPENSSH_PIPE_PATH: &str = r"\\.\pipe\openssh-ssh-agent";
/// NullKey-dedicated fallback named pipe path when `openssh-ssh-agent` is owned by Windows OpenSSH service.
pub const NULLKEY_PIPE_PATH: &str = r"\\.\pipe\nullkey-ssh-agent";

/// Hard upper bound on a single SSH agent protocol message (256 KiB).
const MAX_AGENT_FRAME_BYTES: usize = 256 * 1024;
const OPENSSH_KEY_V1_MAGIC: &[u8] = b"openssh-key-v1\0";

// RFC / OpenSSH agent protocol opcodes.
const SSH_AGENT_FAILURE: u8 = 5;
const SSH_AGENTC_REQUEST_IDENTITIES: u8 = 11;
const SSH_AGENT_IDENTITIES_ANSWER: u8 = 12;
const SSH_AGENTC_SIGN_REQUEST: u8 = 13;
const SSH_AGENT_SIGN_RESPONSE: u8 = 14;

// OpenSSH RSA signature request flags.
const SSH_AGENT_RSA_SHA2_256: u32 = 0x02;
const SSH_AGENT_RSA_SHA2_512: u32 = 0x04;

/// Named pipe binding preference stored in vault settings.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SshPipeMode {
    #[default]
    Auto,
    #[serde(rename = "openssh_only")]
    OpenSshOnly,
    #[serde(rename = "nullkey_only")]
    NullKeyOnly,
}

impl SshPipeMode {
    pub fn from_setting_str(raw: Option<&str>) -> Self {
        match raw.map(str::trim) {
            Some("openssh_only") => Self::OpenSshOnly,
            Some("nullkey_only") => Self::NullKeyOnly,
            _ => Self::Auto,
        }
    }

    pub fn as_setting_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::OpenSshOnly => "openssh_only",
            Self::NullKeyOnly => "nullkey_only",
        }
    }
}

/// Public inspection metadata extracted from an SSH private key stored in File Locker.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct InspectedSshKey {
    pub algorithm: String,
    pub fingerprint_sha256: String,
    pub public_key_openssh: String,
    pub comment: String,
}

/// Caller metadata attached to a confirmation prompt when `ssh_require_confirm = true`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SshSignRequestContext {
    pub file_id: String,
    pub key_label: String,
    pub fingerprint_sha256: String,
    pub algorithm: String,
    pub caller_pid: Option<u32>,
    pub caller_process: Option<String>,
}

/// Async confirmation callback used by the desktop runtime to ask the user before signing.
pub trait SshSignConfirmer: Send + Sync {
    fn confirm_sign<'a>(
        &'a self,
        ctx: &'a SshSignRequestContext,
    ) -> Pin<Box<dyn Future<Output = bool> + Send + 'a>>;
}

/// Runtime status exposed to desktop UI and IPC diagnostics.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SshAgentStatus {
    pub running: bool,
    pub enabled: bool,
    pub pipe_mode: SshPipeMode,
    pub pipe_path: Option<String>,
    pub fallback_used: bool,
    pub loaded_key_count: usize,
    pub sign_count: u64,
    pub last_error: Option<String>,
}

/// Shared runtime counters across active pipe handler tasks.
#[derive(Debug, Default)]
pub struct AgentRuntimeStats {
    pub sign_count: AtomicU64,
}

/// Secret key material kept strictly inside `Zeroizing` buffers in RAM while unlocked.
#[derive(Clone)]
pub enum SshSecretMaterial {
    Ed25519(Zeroizing<[u8; 32]>),
    RsaPkcs8Der(Zeroizing<Vec<u8>>),
}

/// Decrypted SSH key ready to answer `REQUEST_IDENTITIES` and `SIGN_REQUEST`.
pub struct LoadedSshKey {
    pub file_id: String,
    pub label: String,
    pub comment: String,
    pub algorithm: String,
    pub require_confirm: bool,
    pub fingerprint_sha256: String,
    pub public_blob: Vec<u8>,
    pub public_key_openssh: String,
    secret: SshSecretMaterial,
}

impl LoadedSshKey {
    pub fn sign(&self, message: &[u8], flags: u32) -> Result<Vec<u8>> {
        match &self.secret {
            SshSecretMaterial::Ed25519(seed) => {
                let signing_key = EdSigningKey::from_bytes(seed);
                let sig = signing_key.sign(message).to_bytes();
                let mut blob = Vec::with_capacity(4 + 11 + 4 + sig.len());
                write_string(&mut blob, b"ssh-ed25519");
                write_string(&mut blob, &sig);
                Ok(blob)
            }
            SshSecretMaterial::RsaPkcs8Der(der) => {
                let rsa_key = RsaPrivateKey::from_pkcs8_der(der).map_err(|e| {
                    ServiceError::SshAgent(format!("failed to decode RSA PKCS#8 key: {e}"))
                })?;
                let (algo_name, sig_bytes): (&[u8], Vec<u8>) =
                    if (flags & SSH_AGENT_RSA_SHA2_512) != 0 {
                        let signer = RsaSigningKey::<Sha512>::new(rsa_key);
                        (b"rsa-sha2-512", RsaSigner::sign(&signer, message).to_vec())
                    } else if (flags & SSH_AGENT_RSA_SHA2_256) != 0 {
                        let signer = RsaSigningKey::<Sha256>::new(rsa_key);
                        (b"rsa-sha2-256", RsaSigner::sign(&signer, message).to_vec())
                    } else {
                        let signer = RsaSigningKey::<Sha1>::new(rsa_key);
                        (b"ssh-rsa", RsaSigner::sign(&signer, message).to_vec())
                    };
                let mut blob = Vec::with_capacity(4 + algo_name.len() + 4 + sig_bytes.len());
                write_string(&mut blob, algo_name);
                write_string(&mut blob, &sig_bytes);
                Ok(blob)
            }
        }
    }
}

struct ParsedSshKey {
    inspected: InspectedSshKey,
    public_blob: Vec<u8>,
    secret: SshSecretMaterial,
}

/// Inspect an unencrypted SSH private key (`OpenSSH`, `PKCS#8`, or `PKCS#1` PEM) and return
/// its algorithm, `SHA256:...` fingerprint, and OpenSSH public key line without saving anything.
pub fn inspect_ssh_private_key(raw: &[u8]) -> Result<InspectedSshKey> {
    parse_ssh_private_key_bytes(raw).map(|p| p.inspected)
}

/// Decrypt all `vault_files` with `ssh_enabled = true` into RAM as ready-to-serve [`LoadedSshKey`]s.
/// Invalid/corrupted entries are skipped and returned cleanly? No: we skip unreadable entries only
/// if decrypt fails with non-key reason? Wait: if an enabled entry fails to decrypt/parse, log and
/// continue loading remaining enabled keys so one broken file doesn't break all SSH keys, returning
/// loaded keys alongside the last error if any.
pub fn load_enabled_ssh_keys(
    db: &Database,
    paths: &PathConfig,
    vault_dek: &[u8; 32],
) -> Result<(Vec<Arc<LoadedSshKey>>, Option<String>)> {
    let rows = db.list_vault_file_rows()?;
    let mut loaded = Vec::new();
    let mut last_err: Option<String> = None;

    for row in rows {
        if !row.ssh_enabled {
            continue;
        }
        match decrypt_vault_file_bytes_in_memory(db, paths, vault_dek, &row.id) {
            Ok((filename, plaintext)) => match parse_ssh_private_key_bytes(&plaintext) {
                Ok(parsed) => {
                    loaded.push(Arc::new(LoadedSshKey {
                        file_id: row.id,
                        label: filename,
                        comment: parsed.inspected.comment,
                        algorithm: parsed.inspected.algorithm,
                        require_confirm: row.ssh_require_confirm,
                        fingerprint_sha256: parsed.inspected.fingerprint_sha256,
                        public_blob: parsed.public_blob,
                        public_key_openssh: parsed.inspected.public_key_openssh,
                        secret: parsed.secret,
                    }));
                }
                Err(e) => {
                    last_err = Some(format!("SSH key '{}' skipped: {e}", row.id));
                }
            },
            Err(e) => {
                last_err = Some(format!("SSH key '{}' decrypt failed: {e}", row.id));
            }
        }
    }

    Ok((loaded, last_err))
}

fn parse_ssh_private_key_bytes(raw: &[u8]) -> Result<ParsedSshKey> {
    let text = std::str::from_utf8(raw).map_err(|_| {
        ServiceError::SshAgent("SSH private key must be UTF-8 PEM/OpenSSH text".into())
    })?;
    let trimmed = text.trim();

    if trimmed.contains("-----BEGIN OPENSSH PRIVATE KEY-----") {
        let b64 = extract_pem_body(trimmed, "OPENSSH PRIVATE KEY")?;
        let der = Zeroizing::new(STANDARD.decode(b64).map_err(|e| {
            ServiceError::SshAgent(format!("invalid OpenSSH private key base64: {e}"))
        })?);
        return parse_openssh_v1(&der);
    }

    if trimmed.contains("-----BEGIN ENCRYPTED PRIVATE KEY-----") {
        return Err(ServiceError::SshAgent(
            "Passphrase-protected PKCS#8 keys are not supported directly. Strip the old passphrase (`ssh-keygen -p -N \"\"`) before storing in NullKey's encrypted File Locker.".into(),
        ));
    }

    if trimmed.contains("-----BEGIN PRIVATE KEY-----") {
        let b64 = extract_pem_body(trimmed, "PRIVATE KEY")?;
        let der = Zeroizing::new(
            STANDARD
                .decode(b64)
                .map_err(|e| ServiceError::SshAgent(format!("invalid PKCS#8 base64: {e}")))?,
        );
        if let Some((pk, seed)) = try_parse_ed25519_pkcs8_der(&der) {
            return Ok(build_ed25519_parsed(&pk, seed, String::new()));
        }
        if let Ok(rsa_key) = RsaPrivateKey::from_pkcs8_der(&der) {
            return build_rsa_parsed(&rsa_key, der, String::new());
        }
        return Err(ServiceError::SshAgent(
            "unsupported PKCS#8 key algorithm (only Ed25519 and RSA are supported)".into(),
        ));
    }

    if trimmed.contains("-----BEGIN RSA PRIVATE KEY-----") {
        if trimmed.contains("Proc-Type: 4,ENCRYPTED") {
            return Err(ServiceError::SshAgent(
                "Passphrase-protected PKCS#1 RSA keys are not supported directly. Strip the old passphrase before storing in NullKey.".into(),
            ));
        }
        let b64 = extract_pem_body(trimmed, "RSA PRIVATE KEY")?;
        let pkcs1_der = Zeroizing::new(
            STANDARD
                .decode(b64)
                .map_err(|e| ServiceError::SshAgent(format!("invalid PKCS#1 base64: {e}")))?,
        );
        let rsa_key = RsaPrivateKey::from_pkcs1_der(&pkcs1_der)
            .map_err(|e| ServiceError::SshAgent(format!("invalid PKCS#1 RSA private key: {e}")))?;
        let pkcs8_doc = rsa_key.to_pkcs8_der().map_err(|e| {
            ServiceError::SshAgent(format!("failed to convert RSA PKCS#1 to PKCS#8: {e}"))
        })?;
        let pkcs8_der = Zeroizing::new(pkcs8_doc.as_bytes().to_vec());
        return build_rsa_parsed(&rsa_key, pkcs8_der, String::new());
    }

    Err(ServiceError::SshAgent(
        "unrecognized SSH private key format (expected OpenSSH, PKCS#8, or PKCS#1 RSA PEM)".into(),
    ))
}

fn extract_pem_body(pem: &str, label: &str) -> Result<String> {
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let start_idx = pem
        .find(&begin)
        .ok_or_else(|| ServiceError::SshAgent(format!("missing PEM header '{begin}'")))?
        + begin.len();
    let rest = &pem[start_idx..];
    let end_idx = rest
        .find(&end)
        .ok_or_else(|| ServiceError::SshAgent(format!("missing PEM footer '{end}'")))?;
    let body: String = rest[..end_idx]
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    if body.is_empty() {
        return Err(ServiceError::SshAgent(format!("empty PEM block '{label}'")));
    }
    Ok(body)
}

fn parse_openssh_v1(blob: &[u8]) -> Result<ParsedSshKey> {
    if !blob.starts_with(OPENSSH_KEY_V1_MAGIC) {
        return Err(ServiceError::SshAgent(
            "invalid OpenSSH key magic header".into(),
        ));
    }
    let mut cursor = OPENSSH_KEY_V1_MAGIC.len();
    let ciphername = read_string(blob, &mut cursor)?;
    let kdfname = read_string(blob, &mut cursor)?;
    let _kdfoptions = read_string(blob, &mut cursor)?;
    let num_keys = read_u32(blob, &mut cursor)?;
    if num_keys != 1 {
        return Err(ServiceError::SshAgent(format!(
            "expected 1 key in OpenSSH file, found {num_keys}"
        )));
    }
    if ciphername != b"none" || kdfname != b"none" {
        return Err(ServiceError::SshAgent(
            "Passphrase-protected OpenSSH keys are not supported directly. Strip the old passphrase (`ssh-keygen -p -N \"\"`) so NullKey can store it encrypted under XChaCha20-Poly1305.".into(),
        ));
    }

    let _outer_pubkey = read_string(blob, &mut cursor)?;
    let priv_section = read_string(blob, &mut cursor)?;

    let mut pcur = 0usize;
    let check1 = read_u32(priv_section, &mut pcur)?;
    let check2 = read_u32(priv_section, &mut pcur)?;
    if check1 != check2 {
        return Err(ServiceError::SshAgent(
            "OpenSSH private key checkint mismatch".into(),
        ));
    }

    let key_type = read_string(priv_section, &mut pcur)?;
    match key_type {
        b"ssh-ed25519" => {
            let pk_bytes = read_string(priv_section, &mut pcur)?;
            let sk_bytes = read_string(priv_section, &mut pcur)?;
            let comment_bytes = read_string(priv_section, &mut pcur)?;
            if pk_bytes.len() != 32 || sk_bytes.len() != 64 {
                return Err(ServiceError::SshAgent(
                    "invalid ssh-ed25519 key length in OpenSSH blob".into(),
                ));
            }
            if !constant_time_eq(pk_bytes, &sk_bytes[32..64]) {
                return Err(ServiceError::SshAgent(
                    "ssh-ed25519 public/private half mismatch".into(),
                ));
            }
            let mut pk = [0u8; 32];
            pk.copy_from_slice(pk_bytes);
            let mut seed = Zeroizing::new([0u8; 32]);
            seed.copy_from_slice(&sk_bytes[..32]);
            let verifier_pk = EdSigningKey::from_bytes(&seed).verifying_key().to_bytes();
            if !constant_time_eq(&pk, &verifier_pk) {
                return Err(ServiceError::SshAgent(
                    "ssh-ed25519 seed does not match embedded public key".into(),
                ));
            }
            let comment = String::from_utf8_lossy(comment_bytes).into_owned();
            Ok(build_ed25519_parsed(&pk, seed, comment))
        }
        b"ssh-rsa" => {
            let n_bytes = read_string(priv_section, &mut pcur)?;
            let e_bytes = read_string(priv_section, &mut pcur)?;
            let d_bytes = read_string(priv_section, &mut pcur)?;
            let _iqmp_bytes = read_string(priv_section, &mut pcur)?;
            let p_bytes = read_string(priv_section, &mut pcur)?;
            let q_bytes = read_string(priv_section, &mut pcur)?;
            let comment_bytes = read_string(priv_section, &mut pcur)?;

            let n = mpint_to_boxed_uint(n_bytes, None)?;
            let n_bits = n.bits_precision();
            let e = mpint_to_boxed_uint(e_bytes, None)?;
            let d = mpint_to_boxed_uint(d_bytes, Some(n_bits))?;
            let p = mpint_to_boxed_uint(p_bytes, Some(n_bits))?;
            let q = mpint_to_boxed_uint(q_bytes, Some(n_bits))?;

            let rsa_key = RsaPrivateKey::from_components(n, e, d, vec![p, q]).map_err(|err| {
                ServiceError::SshAgent(format!("invalid ssh-rsa components: {err}"))
            })?;
            let pkcs8_doc = rsa_key.to_pkcs8_der().map_err(|err| {
                ServiceError::SshAgent(format!("failed to encode RSA key as PKCS#8: {err}"))
            })?;
            let pkcs8_der = Zeroizing::new(pkcs8_doc.as_bytes().to_vec());
            let comment = String::from_utf8_lossy(comment_bytes).into_owned();
            build_rsa_parsed(&rsa_key, pkcs8_der, comment)
        }
        other => {
            let name = String::from_utf8_lossy(other);
            Err(ServiceError::SshAgent(format!(
                "unsupported OpenSSH key type '{name}' (supported: ssh-ed25519, ssh-rsa)"
            )))
        }
    }
}

fn try_parse_ed25519_pkcs8_der(der: &[u8]) -> Option<([u8; 32], Zeroizing<[u8; 32]>)> {
    const OID_ED25519: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.112");
    let info = PrivateKeyInfoRef::try_from(der).ok()?;
    if info.algorithm.oid != OID_ED25519 {
        return None;
    }
    let raw_pk: &[u8] = info.private_key.as_bytes();
    let seed_slice = if raw_pk.len() == 34 && raw_pk[0] == 0x04 && raw_pk[1] == 0x20 {
        &raw_pk[2..34]
    } else if raw_pk.len() == 32 {
        raw_pk
    } else {
        return None;
    };
    let mut seed = Zeroizing::new([0u8; 32]);
    seed.copy_from_slice(seed_slice);
    let pk = EdSigningKey::from_bytes(&seed).verifying_key().to_bytes();
    Some((pk, seed))
}

fn mpint_to_boxed_uint(mpint: &[u8], target_bits: Option<u32>) -> Result<BoxedUint> {
    if mpint.is_empty() {
        return Err(ServiceError::SshAgent("empty RSA mpint integer".into()));
    }
    if (mpint[0] & 0x80) != 0 {
        return Err(ServiceError::SshAgent(
            "negative mpint not permitted in RSA key".into(),
        ));
    }
    let trimmed = match mpint.iter().position(|&b| b != 0) {
        Some(idx) => &mpint[idx..],
        None => &mpint[mpint.len() - 1..],
    };
    let natural_bits = (trimmed.len() as u32).saturating_mul(8).max(64);
    let bits = target_bits.unwrap_or(natural_bits).max(natural_bits);
    BoxedUint::from_be_slice(trimmed, bits)
        .map_err(|e| ServiceError::SshAgent(format!("invalid RSA mpint integer: {e}")))
}

fn boxed_uint_to_mpint(val: &BoxedUint) -> Vec<u8> {
    let raw = val.to_be_bytes();
    let trimmed = match raw.iter().position(|&b| b != 0) {
        Some(idx) => &raw[idx..],
        None => return Vec::new(),
    };
    if (trimmed[0] & 0x80) != 0 {
        let mut out = Vec::with_capacity(1 + trimmed.len());
        out.push(0);
        out.extend_from_slice(trimmed);
        out
    } else {
        trimmed.to_vec()
    }
}

fn build_ed25519_parsed(pk: &[u8; 32], seed: Zeroizing<[u8; 32]>, comment: String) -> ParsedSshKey {
    let mut public_blob = Vec::with_capacity(4 + 11 + 4 + 32);
    write_string(&mut public_blob, b"ssh-ed25519");
    write_string(&mut public_blob, pk);
    let inspected = finalize_inspected_key("ssh-ed25519", &public_blob, comment);
    ParsedSshKey {
        inspected,
        public_blob,
        secret: SshSecretMaterial::Ed25519(seed),
    }
}

fn build_rsa_parsed(
    rsa_key: &RsaPrivateKey,
    pkcs8_der: Zeroizing<Vec<u8>>,
    comment: String,
) -> Result<ParsedSshKey> {
    use rsa::traits::PublicKeyParts;
    let e_mpint = boxed_uint_to_mpint(rsa_key.e());
    let n_mpint = boxed_uint_to_mpint(rsa_key.n().as_ref());
    let mut public_blob = Vec::with_capacity(4 + 7 + 4 + e_mpint.len() + 4 + n_mpint.len());
    write_string(&mut public_blob, b"ssh-rsa");
    write_string(&mut public_blob, &e_mpint);
    write_string(&mut public_blob, &n_mpint);
    let inspected = finalize_inspected_key("ssh-rsa", &public_blob, comment);
    Ok(ParsedSshKey {
        inspected,
        public_blob,
        secret: SshSecretMaterial::RsaPkcs8Der(pkcs8_der),
    })
}

fn finalize_inspected_key(algorithm: &str, public_blob: &[u8], comment: String) -> InspectedSshKey {
    let digest = Sha256::digest(public_blob);
    let fingerprint_sha256 = format!("SHA256:{}", STANDARD_NO_PAD.encode(digest));
    let blob_b64 = STANDARD.encode(public_blob);
    let public_key_openssh = if comment.trim().is_empty() {
        format!("{algorithm} {blob_b64}")
    } else {
        format!("{algorithm} {blob_b64} {}", comment.trim())
    };
    InspectedSshKey {
        algorithm: algorithm.to_string(),
        fingerprint_sha256,
        public_key_openssh,
        comment,
    }
}

/// Process a single OpenSSH agent protocol message and produce the raw response payload
/// (excluding the 4-byte outer length prefix).
pub async fn handle_agent_message(
    payload: &[u8],
    keys: &[Arc<LoadedSshKey>],
    confirmer: Option<&dyn SshSignConfirmer>,
    stats: &AgentRuntimeStats,
    caller_pid: Option<u32>,
    caller_process: Option<&str>,
) -> Vec<u8> {
    let Some(&opcode) = payload.first() else {
        return vec![SSH_AGENT_FAILURE];
    };

    match opcode {
        SSH_AGENTC_REQUEST_IDENTITIES => {
            let mut out = Vec::with_capacity(5 + keys.len() * 96);
            out.push(SSH_AGENT_IDENTITIES_ANSWER);
            write_u32(&mut out, keys.len() as u32);
            for k in keys {
                write_string(&mut out, &k.public_blob);
                let label_or_comment = if k.comment.trim().is_empty() {
                    k.label.as_str()
                } else {
                    k.comment.as_str()
                };
                write_string(&mut out, label_or_comment.as_bytes());
            }
            out
        }
        SSH_AGENTC_SIGN_REQUEST => {
            let mut cursor = 1usize;
            let Ok(key_blob) = read_string(payload, &mut cursor) else {
                return vec![SSH_AGENT_FAILURE];
            };
            let Ok(data_to_sign) = read_string(payload, &mut cursor) else {
                return vec![SSH_AGENT_FAILURE];
            };
            let Ok(flags) = read_u32(payload, &mut cursor) else {
                return vec![SSH_AGENT_FAILURE];
            };

            let Some(matched) = keys
                .iter()
                .find(|k| constant_time_eq(&k.public_blob, key_blob))
            else {
                return vec![SSH_AGENT_FAILURE];
            };

            if matched.require_confirm {
                let Some(confirm) = confirmer else {
                    return vec![SSH_AGENT_FAILURE];
                };
                let ctx = SshSignRequestContext {
                    file_id: matched.file_id.clone(),
                    key_label: matched.label.clone(),
                    fingerprint_sha256: matched.fingerprint_sha256.clone(),
                    algorithm: matched.algorithm.clone(),
                    caller_pid,
                    caller_process: caller_process.map(ToString::to_string),
                };
                if !confirm.confirm_sign(&ctx).await {
                    return vec![SSH_AGENT_FAILURE];
                }
            }

            let Ok(sig_blob) = matched.sign(data_to_sign, flags) else {
                return vec![SSH_AGENT_FAILURE];
            };
            stats.sign_count.fetch_add(1, Ordering::Relaxed);

            let mut out = Vec::with_capacity(5 + sig_blob.len());
            out.push(SSH_AGENT_SIGN_RESPONSE);
            write_string(&mut out, &sig_blob);
            out
        }
        // Explicitly reject all mutating opcodes (17..=27: add/remove/lock/unlock) and unknown ops.
        _ => vec![SSH_AGENT_FAILURE],
    }
}

fn read_u32(buf: &[u8], cursor: &mut usize) -> Result<u32> {
    let end = cursor
        .checked_add(4)
        .filter(|&e| e <= buf.len())
        .ok_or_else(|| ServiceError::SshAgent("truncated SSH wire u32".into()))?;
    let val = u32::from_be_bytes([
        buf[*cursor],
        buf[*cursor + 1],
        buf[*cursor + 2],
        buf[*cursor + 3],
    ]);
    *cursor = end;
    Ok(val)
}

fn read_string<'a>(buf: &'a [u8], cursor: &mut usize) -> Result<&'a [u8]> {
    let len = read_u32(buf, cursor)? as usize;
    let end = cursor
        .checked_add(len)
        .filter(|&e| e <= buf.len())
        .ok_or_else(|| ServiceError::SshAgent("truncated SSH wire string".into()))?;
    let slice = &buf[*cursor..end];
    *cursor = end;
    Ok(slice)
}

fn write_u32(out: &mut Vec<u8>, val: u32) {
    out.extend_from_slice(&val.to_be_bytes());
}

fn write_string(out: &mut Vec<u8>, bytes: &[u8]) {
    write_u32(out, bytes.len() as u32);
    out.extend_from_slice(bytes);
}

#[cfg(windows)]
fn resolve_pipe_targets(mode: SshPipeMode) -> Vec<(&'static str, bool)> {
    match mode {
        SshPipeMode::Auto => vec![(OPENSSH_PIPE_PATH, false), (NULLKEY_PIPE_PATH, true)],
        SshPipeMode::OpenSshOnly => vec![(OPENSSH_PIPE_PATH, false)],
        SshPipeMode::NullKeyOnly => vec![(NULLKEY_PIPE_PATH, false)],
    }
}

/// Running SSH Named Pipe server handle. Dropping or calling `stop()` tears down the pipe
/// listener and drops/zeroizes all in-RAM private key handles immediately.
pub struct SshAgentHandle {
    pipe_mode: SshPipeMode,
    pipe_path: String,
    fallback_used: bool,
    running: Arc<std::sync::atomic::AtomicBool>,
    keys: Arc<RwLock<Vec<Arc<LoadedSshKey>>>>,
    stats: Arc<AgentRuntimeStats>,
    last_error: Arc<RwLock<Option<String>>>,
    shutdown_tx: watch::Sender<bool>,
    task: Option<tokio::task::JoinHandle<()>>,
    client_tasks: Arc<tokio::sync::Mutex<tokio::task::JoinSet<()>>>,
}

impl SshAgentHandle {
    /// Start listening using the requested `SshPipeMode`, binding the current-user-only DACL
    /// named pipe before accepting clients.
    #[cfg(windows)]
    #[allow(unsafe_code)]
    pub fn start_with_mode(
        mode: SshPipeMode,
        initial_keys: Vec<Arc<LoadedSshKey>>,
        confirmer: Option<Arc<dyn SshSignConfirmer>>,
        initial_error: Option<String>,
    ) -> Result<Self> {
        let sd = Arc::new(
            win32_pipe_acl::OwnerSecurityDescriptor::for_current_user()
                .map_err(ServiceError::SshAgent)?,
        );

        let targets = resolve_pipe_targets(mode);
        let mut last_bind_err = String::new();
        for (pipe_path, is_fallback) in targets {
            match bind_first_pipe_instance(pipe_path, &sd) {
                Ok(first_server) => {
                    return Ok(Self::spawn_accept_loop(
                        mode,
                        pipe_path.to_string(),
                        is_fallback,
                        first_server,
                        sd,
                        initial_keys,
                        confirmer,
                        initial_error,
                    ));
                }
                Err(err_msg) => {
                    last_bind_err = err_msg;
                }
            }
        }

        Err(ServiceError::SshAgent(format!(
            "unable to bind Windows SSH agent named pipe ({mode:?}): {last_bind_err}"
        )))
    }

    /// Start on an explicit custom Windows named pipe path (primarily used by integration tests).
    #[cfg(windows)]
    #[allow(unsafe_code)]
    pub fn start_on_custom_pipe(
        pipe_path: &str,
        initial_keys: Vec<Arc<LoadedSshKey>>,
        confirmer: Option<Arc<dyn SshSignConfirmer>>,
    ) -> Result<Self> {
        let sd = Arc::new(
            win32_pipe_acl::OwnerSecurityDescriptor::for_current_user()
                .map_err(ServiceError::SshAgent)?,
        );
        let first_server =
            bind_first_pipe_instance(pipe_path, &sd).map_err(ServiceError::SshAgent)?;
        Ok(Self::spawn_accept_loop(
            SshPipeMode::NullKeyOnly,
            pipe_path.to_string(),
            false,
            first_server,
            sd,
            initial_keys,
            confirmer,
            None,
        ))
    }

    #[cfg(not(windows))]
    pub fn start_with_mode(
        _mode: SshPipeMode,
        _initial_keys: Vec<Arc<LoadedSshKey>>,
        _confirmer: Option<Arc<dyn SshSignConfirmer>>,
        _initial_error: Option<String>,
    ) -> Result<Self> {
        Err(ServiceError::SshAgent(
            "NullKey Encrypted SSH Agent currently requires Windows Named Pipes".into(),
        ))
    }

    #[cfg(windows)]
    #[allow(clippy::too_many_arguments)]
    fn spawn_accept_loop(
        pipe_mode: SshPipeMode,
        pipe_path: String,
        fallback_used: bool,
        first_server: tokio::net::windows::named_pipe::NamedPipeServer,
        sd: Arc<win32_pipe_acl::OwnerSecurityDescriptor>,
        initial_keys: Vec<Arc<LoadedSshKey>>,
        confirmer: Option<Arc<dyn SshSignConfirmer>>,
        initial_error: Option<String>,
    ) -> Self {
        let keys = Arc::new(RwLock::new(initial_keys));
        let stats = Arc::new(AgentRuntimeStats::default());
        let last_error = Arc::new(RwLock::new(initial_error));
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

        let keys_loop = Arc::clone(&keys);
        let stats_loop = Arc::clone(&stats);
        let last_err_loop = Arc::clone(&last_error);
        let pipe_name_loop = pipe_path.clone();

        let running = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let running_loop = Arc::clone(&running);
        let client_tasks: Arc<tokio::sync::Mutex<tokio::task::JoinSet<()>>> =
            Arc::new(tokio::sync::Mutex::new(tokio::task::JoinSet::new()));
        let clients_loop = Arc::clone(&client_tasks);

        let task = tokio::spawn(async move {
            let mut current_server = first_server;
            loop {
                let connected = tokio::select! {
                    changed = shutdown_rx.changed() => {
                        if changed.is_ok() && *shutdown_rx.borrow() {
                            break;
                        }
                        continue;
                    }
                    res = current_server.connect() => res,
                };

                if let Err(err) = connected {
                    *last_err_loop.write().await = Some(format!("pipe connect error: {err}"));
                    break;
                }

                let connected_server = current_server;
                let (caller_pid, caller_process) = {
                    use std::os::windows::io::AsRawHandle;
                    win32_pipe_acl::lookup_pipe_client_process(
                        connected_server.as_raw_handle() as windows_sys::Win32::Foundation::HANDLE
                    )
                };

                // Re-bind next pipe instance immediately so zero-instance gaps never occur (`BUG-068`).
                let next_server = {
                    let mut attempts = 0u32;
                    loop {
                        match bind_next_pipe_instance(&pipe_name_loop, &sd) {
                            Ok(ns) => break Some(ns),
                            Err(err_msg) => {
                                attempts += 1;
                                if attempts >= 20 {
                                    *last_err_loop.write().await = Some(err_msg);
                                    break None;
                                }
                                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                                if *shutdown_rx.borrow() {
                                    break None;
                                }
                            }
                        }
                    }
                };

                let conn_keys = Arc::clone(&keys_loop);
                let conn_stats = Arc::clone(&stats_loop);
                let conn_confirmer = confirmer.clone();
                let mut conn_shutdown = shutdown_rx.clone();
                {
                    let mut set = clients_loop.lock().await;
                    while set.try_join_next().is_some() {}
                    set.spawn(async move {
                        serve_pipe_client(
                            connected_server,
                            conn_keys,
                            conn_confirmer,
                            conn_stats,
                            caller_pid,
                            caller_process,
                            &mut conn_shutdown,
                        )
                        .await;
                    });
                }

                match next_server {
                    Some(ns) => current_server = ns,
                    None => break,
                }
            }
            running_loop.store(false, Ordering::SeqCst);
        });

        Self {
            pipe_mode,
            pipe_path,
            fallback_used,
            running,
            keys,
            stats,
            last_error,
            shutdown_tx,
            task: Some(task),
            client_tasks,
        }
    }

    pub async fn reload_keys(&self, new_keys: Vec<Arc<LoadedSshKey>>, last_err: Option<String>) {
        *self.keys.write().await = new_keys;
        if self.running.load(Ordering::SeqCst) || last_err.is_some() {
            *self.last_error.write().await = last_err;
        }
    }

    pub async fn status(&self, enabled: bool) -> SshAgentStatus {
        let count = self.keys.read().await.len();
        let last_error = self.last_error.read().await.clone();
        SshAgentStatus {
            running: self.running.load(Ordering::SeqCst),
            enabled,
            pipe_mode: self.pipe_mode,
            pipe_path: Some(self.pipe_path.clone()),
            fallback_used: self.fallback_used,
            loaded_key_count: count,
            sign_count: self.stats.sign_count.load(Ordering::Relaxed),
            last_error,
        }
    }

    pub fn pipe_path(&self) -> &str {
        &self.pipe_path
    }

    /// Immediately clear all in-memory keys and abort both the pipe listener and active client tasks (`BUG-048`).
    pub async fn stop(&mut self) {
        self.running.store(false, Ordering::SeqCst);
        let _ = self.shutdown_tx.send(true);
        self.keys.write().await.clear();
        if let Some(task) = self.task.take() {
            task.abort();
            let _ = task.await;
        }
        let mut set = self.client_tasks.lock().await;
        set.abort_all();
        while set.join_next().await.is_some() {}
    }
}

impl Drop for SshAgentHandle {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Ok(mut guard) = self.keys.try_write() {
            guard.clear();
        }
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn bind_first_pipe_instance(
    pipe_path: &str,
    sd: &win32_pipe_acl::OwnerSecurityDescriptor,
) -> std::result::Result<tokio::net::windows::named_pipe::NamedPipeServer, String> {
    let mut opts = tokio::net::windows::named_pipe::ServerOptions::new();
    opts.first_pipe_instance(true)
        .reject_remote_clients(true)
        .max_instances(16);
    let mut sa = sd.security_attributes();
    // SAFETY: `sa` points to a valid `SECURITY_ATTRIBUTES` struct whose lifetime spans this call.
    unsafe {
        opts.create_with_security_attributes_raw(
            pipe_path,
            (&mut sa as *mut windows_sys::Win32::Security::SECURITY_ATTRIBUTES)
                .cast::<std::ffi::c_void>(),
        )
    }
    .map_err(|e| format!("failed to bind {pipe_path}: {e}"))
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn bind_next_pipe_instance(
    pipe_path: &str,
    sd: &win32_pipe_acl::OwnerSecurityDescriptor,
) -> std::result::Result<tokio::net::windows::named_pipe::NamedPipeServer, String> {
    let mut opts = tokio::net::windows::named_pipe::ServerOptions::new();
    opts.reject_remote_clients(true).max_instances(16);
    let mut sa = sd.security_attributes();
    // SAFETY: `sa` points to a valid `SECURITY_ATTRIBUTES` struct whose lifetime spans this call.
    unsafe {
        opts.create_with_security_attributes_raw(
            pipe_path,
            (&mut sa as *mut windows_sys::Win32::Security::SECURITY_ATTRIBUTES)
                .cast::<std::ffi::c_void>(),
        )
    }
    .map_err(|e| format!("failed to create next instance on {pipe_path}: {e}"))
}

#[cfg(windows)]
async fn serve_pipe_client(
    mut pipe: tokio::net::windows::named_pipe::NamedPipeServer,
    keys: Arc<RwLock<Vec<Arc<LoadedSshKey>>>>,
    confirmer: Option<Arc<dyn SshSignConfirmer>>,
    stats: Arc<AgentRuntimeStats>,
    caller_pid: Option<u32>,
    caller_process: Option<String>,
    shutdown_rx: &mut watch::Receiver<bool>,
) {
    let mut len_buf = [0u8; 4];
    loop {
        let read_res = tokio::select! {
            changed = shutdown_rx.changed() => {
                if changed.is_ok() && *shutdown_rx.borrow() {
                    break;
                }
                continue;
            }
            res = pipe.read_exact(&mut len_buf) => res,
        };
        if read_res.is_err() {
            break;
        }
        let msg_len = u32::from_be_bytes(len_buf) as usize;
        if msg_len == 0 || msg_len > MAX_AGENT_FRAME_BYTES {
            break;
        }
        let mut payload = vec![0u8; msg_len];
        if pipe.read_exact(&mut payload).await.is_err() {
            break;
        }

        let keys_snapshot: Vec<Arc<LoadedSshKey>> = keys.read().await.clone();
        let response = handle_agent_message(
            &payload,
            &keys_snapshot,
            confirmer.as_deref(),
            &stats,
            caller_pid,
            caller_process.as_deref(),
        )
        .await;

        let mut framed = Vec::with_capacity(4 + response.len());
        framed.extend_from_slice(&(response.len() as u32).to_be_bytes());
        framed.extend_from_slice(&response);
        if pipe.write_all(&framed).await.is_err() || pipe.flush().await.is_err() {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::file_locker::import_vault_file;
    use apm_core::config::PathConfig;
    use apm_core::db::Database;
    use ed25519_dalek::{
        Signature as EdSignature, Verifier as EdVerifier, VerifyingKey as EdVerifyingKey,
    };
    use rsa::pkcs1v15::{Signature as RsaSignature, VerifyingKey as RsaVerifyingKey};
    use rsa::traits::{PrivateKeyParts, PublicKeyParts};
    use std::sync::atomic::AtomicBool;
    use tempfile::TempDir;

    fn make_openssh_ed25519_pem(seed: [u8; 32], comment: &str) -> String {
        let sk = EdSigningKey::from_bytes(&seed);
        let pk = sk.verifying_key().to_bytes();

        let mut pub_blob = Vec::new();
        write_string(&mut pub_blob, b"ssh-ed25519");
        write_string(&mut pub_blob, &pk);

        let mut sk_pair = [0u8; 64];
        sk_pair[..32].copy_from_slice(&seed);
        sk_pair[32..].copy_from_slice(&pk);

        let mut priv_section = Vec::new();
        write_u32(&mut priv_section, 0x1122_3344);
        write_u32(&mut priv_section, 0x1122_3344);
        write_string(&mut priv_section, b"ssh-ed25519");
        write_string(&mut priv_section, &pk);
        write_string(&mut priv_section, &sk_pair);
        write_string(&mut priv_section, comment.as_bytes());
        let mut pad = 1u8;
        while priv_section.len() % 8 != 0 {
            priv_section.push(pad);
            pad = pad.wrapping_add(1);
        }

        let mut outer = Vec::from(OPENSSH_KEY_V1_MAGIC);
        write_string(&mut outer, b"none");
        write_string(&mut outer, b"none");
        write_string(&mut outer, b"");
        write_u32(&mut outer, 1);
        write_string(&mut outer, &pub_blob);
        write_string(&mut outer, &priv_section);

        format!(
            "-----BEGIN OPENSSH PRIVATE KEY-----\n{}\n-----END OPENSSH PRIVATE KEY-----\n",
            STANDARD.encode(outer)
        )
    }

    fn make_openssh_rsa_pem(rsa_key: &RsaPrivateKey, comment: &str) -> String {
        let n_mpint = boxed_uint_to_mpint(rsa_key.n().as_ref());
        let e_mpint = boxed_uint_to_mpint(rsa_key.e());
        let d_mpint = boxed_uint_to_mpint(rsa_key.d());
        let primes = rsa_key.primes();
        let p_mpint = boxed_uint_to_mpint(&primes[0]);
        let q_mpint = boxed_uint_to_mpint(&primes[1]);

        let mut pub_blob = Vec::new();
        write_string(&mut pub_blob, b"ssh-rsa");
        write_string(&mut pub_blob, &e_mpint);
        write_string(&mut pub_blob, &n_mpint);

        let mut priv_section = Vec::new();
        write_u32(&mut priv_section, 0x5566_7788);
        write_u32(&mut priv_section, 0x5566_7788);
        write_string(&mut priv_section, b"ssh-rsa");
        write_string(&mut priv_section, &n_mpint);
        write_string(&mut priv_section, &e_mpint);
        write_string(&mut priv_section, &d_mpint);
        write_string(&mut priv_section, &[1]); // iqmp placeholder unused by parser
        write_string(&mut priv_section, &p_mpint);
        write_string(&mut priv_section, &q_mpint);
        write_string(&mut priv_section, comment.as_bytes());
        let mut pad = 1u8;
        while priv_section.len() % 8 != 0 {
            priv_section.push(pad);
            pad = pad.wrapping_add(1);
        }

        let mut outer = Vec::from(OPENSSH_KEY_V1_MAGIC);
        write_string(&mut outer, b"none");
        write_string(&mut outer, b"none");
        write_string(&mut outer, b"");
        write_u32(&mut outer, 1);
        write_string(&mut outer, &pub_blob);
        write_string(&mut outer, &priv_section);

        format!(
            "-----BEGIN OPENSSH PRIVATE KEY-----\n{}\n-----END OPENSSH PRIVATE KEY-----\n",
            STANDARD.encode(outer)
        )
    }

    struct StaticConfirmer {
        allow: AtomicBool,
    }
    impl SshSignConfirmer for StaticConfirmer {
        fn confirm_sign<'a>(
            &'a self,
            _ctx: &'a SshSignRequestContext,
        ) -> Pin<Box<dyn Future<Output = bool> + Send + 'a>> {
            let allowed = self.allow.load(Ordering::Relaxed);
            Box::pin(async move { allowed })
        }
    }

    #[tokio::test]
    async fn ed25519_inspect_load_identities_sign_and_reject_mutating() {
        let dir = TempDir::new().expect("tempdir");
        let paths = PathConfig::from_base(dir.path());
        let db = Database::open(paths.db_path()).expect("open db");
        let dek = [0x42u8; 32];

        let seed = [0x17u8; 32];
        let pem = make_openssh_ed25519_pem(seed, "alice@nullkey");
        let inspected = inspect_ssh_private_key(pem.as_bytes()).expect("inspect ed25519");
        assert_eq!(inspected.algorithm, "ssh-ed25519");
        assert!(inspected.fingerprint_sha256.starts_with("SHA256:"));
        assert!(inspected.public_key_openssh.starts_with("ssh-ed25519 "));
        assert!(inspected.public_key_openssh.ends_with(" alice@nullkey"));

        let src_path = dir.path().join("id_ed25519");
        std::fs::write(&src_path, pem.as_bytes()).expect("write src");
        let summary = import_vault_file(&db, &paths, &dek, &src_path, "test ssh key", false)
            .expect("import locker");
        db.update_vault_file_ssh_policy(
            &summary.file.id,
            true,
            false,
            Some(&inspected.fingerprint_sha256),
            Some(&inspected.public_key_openssh),
        )
        .expect("update policy");

        let (keys, err) = load_enabled_ssh_keys(&db, &paths, &dek).expect("load keys");
        assert!(err.is_none());
        assert_eq!(keys.len(), 1);

        let stats = AgentRuntimeStats::default();
        let id_resp = handle_agent_message(
            &[SSH_AGENTC_REQUEST_IDENTITIES],
            &keys,
            None,
            &stats,
            None,
            None,
        )
        .await;
        assert_eq!(id_resp[0], SSH_AGENT_IDENTITIES_ANSWER);
        let mut cur = 1usize;
        let count = read_u32(&id_resp, &mut cur).expect("count");
        assert_eq!(count, 1);
        let pub_blob = read_string(&id_resp, &mut cur).expect("pub blob").to_vec();
        assert_eq!(pub_blob, keys[0].public_blob);

        let payload_to_sign = b"ssh-userauth-challenge-123";
        let mut sign_req = vec![SSH_AGENTC_SIGN_REQUEST];
        write_string(&mut sign_req, &pub_blob);
        write_string(&mut sign_req, payload_to_sign);
        write_u32(&mut sign_req, 0);

        let sign_resp =
            handle_agent_message(&sign_req, &keys, None, &stats, Some(42), Some("git.exe")).await;
        assert_eq!(sign_resp[0], SSH_AGENT_SIGN_RESPONSE);
        let mut scur = 1usize;
        let sig_envelope = read_string(&sign_resp, &mut scur).expect("sig envelope");
        let mut ecur = 0usize;
        assert_eq!(
            read_string(sig_envelope, &mut ecur).expect("algo"),
            b"ssh-ed25519"
        );
        let raw_sig = read_string(sig_envelope, &mut ecur).expect("sig bytes");
        let sig = EdSignature::from_slice(raw_sig).expect("valid 64B ed25519 sig");
        let vk =
            EdVerifyingKey::from_bytes(&EdSigningKey::from_bytes(&seed).verifying_key().to_bytes())
                .expect("vk");
        vk.verify_strict(payload_to_sign, &sig)
            .expect("signature must verify");
        assert_eq!(stats.sign_count.load(Ordering::Relaxed), 1);

        // Mutating opcodes (17..=27) must fail cleanly.
        for op in [17u8, 18, 19, 20, 22, 23] {
            let resp = handle_agent_message(&[op], &keys, None, &stats, None, None).await;
            assert_eq!(resp, vec![SSH_AGENT_FAILURE]);
        }
    }

    #[tokio::test]
    async fn rsa_openssh_inspect_and_sha256_sha512_sign() {
        let mut rng = apm_crypto::memlock::os_rng();
        let rsa_sk = RsaPrivateKey::new(&mut rng, 1024).expect("gen 1024 rsa");
        let rsa_pk = rsa::PublicKey::from(&rsa_sk);
        let pem = make_openssh_rsa_pem(&rsa_sk, "ci@nullkey");
        let inspected = inspect_ssh_private_key(pem.as_bytes()).expect("inspect rsa");
        assert_eq!(inspected.algorithm, "ssh-rsa");

        let parsed = parse_ssh_private_key_bytes(pem.as_bytes()).expect("parse rsa");
        let key = Arc::new(LoadedSshKey {
            file_id: "rsa-1".into(),
            label: "id_rsa".into(),
            comment: parsed.inspected.comment,
            algorithm: parsed.inspected.algorithm,
            require_confirm: false,
            fingerprint_sha256: parsed.inspected.fingerprint_sha256,
            public_blob: parsed.public_blob.clone(),
            public_key_openssh: parsed.inspected.public_key_openssh,
            secret: parsed.secret,
        });

        let msg = b"git-push-rsa-verify";
        for (flag, expected_algo) in [
            (SSH_AGENT_RSA_SHA2_256, b"rsa-sha2-256".as_slice()),
            (SSH_AGENT_RSA_SHA2_512, b"rsa-sha2-512".as_slice()),
        ] {
            let mut req = vec![SSH_AGENTC_SIGN_REQUEST];
            write_string(&mut req, &parsed.public_blob);
            write_string(&mut req, msg);
            write_u32(&mut req, flag);
            let stats = AgentRuntimeStats::default();
            let resp =
                handle_agent_message(&req, &[Arc::clone(&key)], None, &stats, None, None).await;
            assert_eq!(resp[0], SSH_AGENT_SIGN_RESPONSE);
            let mut cur = 1usize;
            let env = read_string(&resp, &mut cur).expect("env");
            let mut ecur = 0usize;
            assert_eq!(read_string(env, &mut ecur).expect("algo"), expected_algo);
            let sig_bytes = read_string(env, &mut ecur).expect("sig");
            let sig = RsaSignature::try_from(sig_bytes).expect("rsa sig");
            if flag == SSH_AGENT_RSA_SHA2_256 {
                RsaVerifyingKey::<Sha256>::new(rsa_pk.clone())
                    .verify(msg, &sig)
                    .expect("rsa sha256 verify");
            } else {
                RsaVerifyingKey::<Sha512>::new(rsa_pk.clone())
                    .verify(msg, &sig)
                    .expect("rsa sha512 verify");
            }
        }
    }

    #[tokio::test]
    async fn require_confirm_blocks_when_denied_and_passes_when_approved() {
        let seed = [0x99u8; 32];
        let pem = make_openssh_ed25519_pem(seed, "prod-key");
        let parsed = parse_ssh_private_key_bytes(pem.as_bytes()).expect("parse");
        let key = Arc::new(LoadedSshKey {
            file_id: "k1".into(),
            label: "prod_ed25519".into(),
            comment: parsed.inspected.comment,
            algorithm: parsed.inspected.algorithm,
            require_confirm: true,
            fingerprint_sha256: parsed.inspected.fingerprint_sha256,
            public_blob: parsed.public_blob.clone(),
            public_key_openssh: parsed.inspected.public_key_openssh,
            secret: parsed.secret,
        });

        let mut req = vec![SSH_AGENTC_SIGN_REQUEST];
        write_string(&mut req, &parsed.public_blob);
        write_string(&mut req, b"nonce");
        write_u32(&mut req, 0);

        let stats = AgentRuntimeStats::default();
        // No confirmer + require_confirm => fail closed.
        let r_none =
            handle_agent_message(&req, &[Arc::clone(&key)], None, &stats, None, None).await;
        assert_eq!(r_none, vec![SSH_AGENT_FAILURE]);

        let deny_conf = StaticConfirmer {
            allow: AtomicBool::new(false),
        };
        let r_deny = handle_agent_message(
            &req,
            &[Arc::clone(&key)],
            Some(&deny_conf),
            &stats,
            Some(10),
            None,
        )
        .await;
        assert_eq!(r_deny, vec![SSH_AGENT_FAILURE]);

        let allow_conf = StaticConfirmer {
            allow: AtomicBool::new(true),
        };
        let r_allow = handle_agent_message(
            &req,
            &[Arc::clone(&key)],
            Some(&allow_conf),
            &stats,
            Some(10),
            None,
        )
        .await;
        assert_eq!(r_allow[0], SSH_AGENT_SIGN_RESPONSE);
    }

    #[test]
    fn encrypted_openssh_key_is_rejected_with_actionable_message() {
        let mut outer = Vec::from(OPENSSH_KEY_V1_MAGIC);
        write_string(&mut outer, b"aes256-ctr");
        write_string(&mut outer, b"bcrypt");
        write_string(&mut outer, b"salt");
        write_u32(&mut outer, 1);
        write_string(&mut outer, b"pub");
        write_string(&mut outer, b"priv");
        let pem = format!(
            "-----BEGIN OPENSSH PRIVATE KEY-----\n{}\n-----END OPENSSH PRIVATE KEY-----\n",
            STANDARD.encode(outer)
        );
        let err = inspect_ssh_private_key(pem.as_bytes()).expect_err("must reject encrypted key");
        assert!(err.to_string().contains("Passphrase-protected"));
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn named_pipe_loopback_sign_and_stop_teardown() {
        let seed = [0x5Au8; 32];
        let pem = make_openssh_ed25519_pem(seed, "pipe-test");
        let parsed = parse_ssh_private_key_bytes(pem.as_bytes()).expect("parse");
        let pub_blob = parsed.public_blob.clone();
        let key = Arc::new(LoadedSshKey {
            file_id: "pipe-k1".into(),
            label: "pipe-test".into(),
            comment: parsed.inspected.comment,
            algorithm: parsed.inspected.algorithm,
            require_confirm: false,
            fingerprint_sha256: parsed.inspected.fingerprint_sha256,
            public_blob: pub_blob.clone(),
            public_key_openssh: parsed.inspected.public_key_openssh,
            secret: parsed.secret,
        });

        let pipe_name = format!(r"\\.\pipe\nullkey-ssh-test-{}", uuid::Uuid::new_v4());
        let mut handle =
            SshAgentHandle::start_on_custom_pipe(&pipe_name, vec![key], None).expect("bind pipe");

        let mut client = tokio::net::windows::named_pipe::ClientOptions::new()
            .open(&pipe_name)
            .expect("connect client");

        // 1. REQUEST_IDENTITIES over live Windows named pipe
        let req_id = [0u8, 0, 0, 1, SSH_AGENTC_REQUEST_IDENTITIES];
        client.write_all(&req_id).await.expect("write identities");
        let mut len_buf = [0u8; 4];
        client.read_exact(&mut len_buf).await.expect("read len");
        let resp_len = u32::from_be_bytes(len_buf) as usize;
        let mut resp = vec![0u8; resp_len];
        client.read_exact(&mut resp).await.expect("read body");
        assert_eq!(resp[0], SSH_AGENT_IDENTITIES_ANSWER);

        // 2. SIGN_REQUEST over live Windows named pipe
        let mut sign_body = vec![SSH_AGENTC_SIGN_REQUEST];
        write_string(&mut sign_body, &pub_blob);
        write_string(&mut sign_body, b"pipe-challenge");
        write_u32(&mut sign_body, 0);
        let mut framed = Vec::with_capacity(4 + sign_body.len());
        framed.extend_from_slice(&(sign_body.len() as u32).to_be_bytes());
        framed.extend_from_slice(&sign_body);
        client.write_all(&framed).await.expect("write sign");

        client
            .read_exact(&mut len_buf)
            .await
            .expect("read sign len");
        let s_len = u32::from_be_bytes(len_buf) as usize;
        let mut s_resp = vec![0u8; s_len];
        client
            .read_exact(&mut s_resp)
            .await
            .expect("read sign body");
        assert_eq!(s_resp[0], SSH_AGENT_SIGN_RESPONSE);

        let st = handle.status(true).await;
        assert_eq!(st.sign_count, 1);
        assert_eq!(st.loaded_key_count, 1);

        // 3. Vault lock teardown wipes keys & shuts down listener cleanly.
        drop(client);
        handle.stop().await;
        let post_stop = handle.status(false).await;
        assert_eq!(post_stop.loaded_key_count, 0);
        assert!(
            tokio::net::windows::named_pipe::ClientOptions::new()
                .open(&pipe_name)
                .is_err()
        );
    }
}
