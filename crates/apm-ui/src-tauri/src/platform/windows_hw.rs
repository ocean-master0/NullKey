#![allow(unsafe_code)]
//! Native Windows Hardware Unlock (`Doc 23`):
//! - Windows Hello interactive biometric/PIN consent (`UserConsentVerifier` / Interop) +
//!   `MS_KEY_STORAGE_PROVIDER` RSA-2048 OAEP key + DPAPI entropy binding (`CryptProtectData`).
//! - Native Win32 `webauthn.dll` (`hmac-secret` extension) for external FIDO2 keys (YubiKey, etc.)
//!   with zero administrator UAC requirement.

use std::ffi::c_void;
use std::ptr;

use apm_crypto::kdf::hkdf_sha3_256;
use apm_crypto::memlock::random_bytes;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use windows::Security::Credentials::UI::{
    UserConsentVerificationResult, UserConsentVerifier, UserConsentVerifierAvailability,
};
use windows::Win32::Foundation::HWND as WINRT_HWND;
use windows::Win32::System::WinRT::{RO_INIT_MULTITHREADED, RoGetActivationFactory, RoInitialize};
use windows_core::{GUID, HSTRING, IInspectable_Vtbl, Interface, Type};
use windows_future::IAsyncOperation;
use windows_sys::Win32::Foundation::{GetLastError, HLOCAL, LocalFree};
use windows_sys::Win32::Security::Cryptography::{
    BCRYPT_OAEP_PADDING_INFO, BCRYPT_SHA256_ALGORITHM, CRYPT_INTEGER_BLOB,
    CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData, MS_KEY_STORAGE_PROVIDER,
    NCRYPT_EXPORT_POLICY_PROPERTY, NCRYPT_KEY_HANDLE, NCRYPT_OVERWRITE_KEY_FLAG,
    NCRYPT_PAD_OAEP_FLAG, NCRYPT_PERSIST_FLAG, NCRYPT_PROV_HANDLE, NCRYPT_RSA_ALGORITHM,
    NCRYPT_UI_POLICY, NCRYPT_UI_POLICY_PROPERTY, NCRYPT_UI_PROTECT_KEY_FLAG,
    NCRYPT_WINDOW_HANDLE_PROPERTY, NCryptCreatePersistedKey, NCryptDecrypt, NCryptDeleteKey,
    NCryptEncrypt, NCryptFinalizeKey, NCryptFreeObject, NCryptOpenKey, NCryptOpenStorageProvider,
    NCryptSetProperty,
};
use zeroize::Zeroizing;

fn to_wide_nul(s: &str) -> Vec<u16> {
    let mut v: Vec<u16> = s.encode_utf16().collect();
    v.push(0);
    v
}

// ---------- Windows Hello (`UserConsentVerifier` + Win32 Interop + CNG KSP + DPAPI) ----------

windows_core::imp::define_interface!(
    IUserConsentVerifierInterop,
    IUserConsentVerifierInterop_Vtbl,
    0x39e050c3_4e74_441a_8dc0_b81104df949c
);

#[repr(C)]
#[allow(non_snake_case)]
pub struct IUserConsentVerifierInterop_Vtbl {
    pub base__: IInspectable_Vtbl,
    pub RequestVerificationForWindowAsync: unsafe extern "system" fn(
        this: *mut c_void,
        app_window: WINRT_HWND,
        message: *mut c_void,
        riid: *const GUID,
        async_operation: *mut *mut c_void,
    ) -> windows_core::HRESULT,
}

fn ensure_winrt_init() {
    // SAFETY: Safe idempotent WinRT apartment init on worker thread (`RPC_E_CHANGED_MODE` tolerated).
    unsafe {
        let _ = RoInitialize(RO_INIT_MULTITHREADED);
    }
}

pub fn hello_is_available() -> bool {
    std::thread::spawn(|| {
        ensure_winrt_init();
        let Ok(op) = UserConsentVerifier::CheckAvailabilityAsync() else {
            return false;
        };
        matches!(op.join(), Ok(UserConsentVerifierAvailability::Available))
    })
    .join()
    .unwrap_or(false)
}

fn hello_verify_user(hwnd_raw: isize, message: &str) -> Result<(), String> {
    let msg_owned = message.to_string();
    std::thread::spawn(move || -> Result<(), String> {
        ensure_winrt_init();
        let h_msg = HSTRING::from(msg_owned);

        let result = if hwnd_raw != 0 {
            let interop: windows_core::Result<IUserConsentVerifierInterop> =
                // SAFETY: Calling WinRT activation factory for documented IUserConsentVerifierInterop.
                unsafe {
                    RoGetActivationFactory(&HSTRING::from(
                        "Windows.Security.Credentials.UI.UserConsentVerifier",
                    ))
                };
            if let Ok(iface) = interop {
                let async_op: windows_core::Result<
                    IAsyncOperation<UserConsentVerificationResult>,
                > = unsafe {
                    let mut raw_op: *mut c_void = ptr::null_mut();
                    let hr = (Interface::vtable(&iface).RequestVerificationForWindowAsync)(
                        Interface::as_raw(&iface),
                        WINRT_HWND(hwnd_raw as *mut c_void),
                        std::mem::transmute_copy(&h_msg),
                        &IAsyncOperation::<UserConsentVerificationResult>::IID,
                        &mut raw_op,
                    );
                    if hr.is_err() {
                        Err(windows_core::Error::from_hresult(hr))
                    } else {
                        IAsyncOperation::<UserConsentVerificationResult>::from_abi(raw_op)
                    }
                };
                match async_op {
                    Ok(op) => op.join().map_err(|e| format!("Windows Hello error: {e}"))?,
                    Err(_) => UserConsentVerifier::RequestVerificationAsync(&h_msg)
                        .and_then(|op| op.join())
                        .map_err(|e| format!("Windows Hello prompt error: {e}"))?,
                }
            } else {
                UserConsentVerifier::RequestVerificationAsync(&h_msg)
                    .and_then(|op| op.join())
                    .map_err(|e| format!("Windows Hello prompt error: {e}"))?
            }
        } else {
            UserConsentVerifier::RequestVerificationAsync(&h_msg)
                .and_then(|op| op.join())
                .map_err(|e| format!("Windows Hello prompt error: {e}"))?
        };

        match result {
            UserConsentVerificationResult::Verified => Ok(()),
            UserConsentVerificationResult::Canceled => {
                Err("Windows Hello verification was canceled.".into())
            }
            UserConsentVerificationResult::DeviceNotPresent
            | UserConsentVerificationResult::NotConfiguredForUser => {
                Err("Windows Hello is not configured on this Windows device.".into())
            }
            UserConsentVerificationResult::DisabledByPolicy => {
                Err("Windows Hello is disabled by Windows group policy.".into())
            }
            UserConsentVerificationResult::RetriesExhausted => {
                Err("Windows Hello failed too many verification retries.".into())
            }
            _ => Err("Windows Hello verification did not succeed.".into()),
        }
    })
    .join()
    .map_err(|_| "Windows Hello worker thread terminated unexpectedly.".to_string())?
}

fn hello_ksp_key_name(slot_id: &str) -> Vec<u16> {
    to_wide_nul(&format!("NullKey_Hello_{slot_id}"))
}

fn hello_dpapi_entropy(
    pepper: &[u8],
    salt: &[u8; 32],
    slot_id: &str,
) -> Result<Zeroizing<[u8; 32]>, String> {
    let mut info = Vec::with_capacity(24 + slot_id.len());
    info.extend_from_slice(b"nullkey/hello/dpapi/");
    info.extend_from_slice(slot_id.as_bytes());
    hkdf_sha3_256(pepper, Some(salt), &info).map_err(|e| format!("HKDF entropy error: {e}"))
}

fn dpapi_protect(data: &[u8], entropy: &[u8]) -> Result<Vec<u8>, String> {
    let in_blob = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(data.len()).map_err(|_| "blob too large".to_string())?,
        pbData: data.as_ptr().cast_mut(),
    };
    let ent_blob = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(entropy.len()).map_err(|_| "entropy too large".to_string())?,
        pbData: entropy.as_ptr().cast_mut(),
    };
    let mut out_blob = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: ptr::null_mut(),
    };
    let desc = to_wide_nul("NullKey Windows Hello Slot");
    // SAFETY: Valid input/entropy blobs; output buffer freed cleanly via `LocalFree`.
    let ok = unsafe {
        CryptProtectData(
            &in_blob,
            desc.as_ptr(),
            &ent_blob,
            ptr::null(),
            ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        )
    };
    if ok == 0 {
        let code = unsafe { GetLastError() };
        return Err(format!(
            "Windows DPAPI protection failed (error 0x{code:08x})."
        ));
    }
    if out_blob.pbData.is_null() || out_blob.cbData == 0 {
        if !out_blob.pbData.is_null() {
            // SAFETY: Free empty allocation returned by `CryptProtectData`.
            unsafe {
                LocalFree(out_blob.pbData as HLOCAL);
            }
        }
        return Err("Windows DPAPI protection returned an empty buffer.".into());
    }
    // SAFETY: `out_blob` was populated by `CryptProtectData` and copied before `LocalFree`.
    let bytes = unsafe {
        let slice = std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize);
        let copy = slice.to_vec();
        LocalFree(out_blob.pbData as HLOCAL);
        copy
    };
    Ok(bytes)
}

fn dpapi_unprotect(data: &[u8], entropy: &[u8]) -> Result<Zeroizing<Vec<u8>>, String> {
    let in_blob = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(data.len()).map_err(|_| "blob too large".to_string())?,
        pbData: data.as_ptr().cast_mut(),
    };
    let ent_blob = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(entropy.len()).map_err(|_| "entropy too large".to_string())?,
        pbData: entropy.as_ptr().cast_mut(),
    };
    let mut out_blob = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: ptr::null_mut(),
    };
    // SAFETY: Valid input/entropy blobs; decrypted buffer wiped via Zeroizing and freed with LocalFree.
    let ok = unsafe {
        CryptUnprotectData(
            &in_blob,
            ptr::null_mut(),
            &ent_blob,
            ptr::null(),
            ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        )
    };
    if ok == 0 {
        return Err("DPAPI decryption failed (key revoked or vault mismatch).".into());
    }
    if out_blob.pbData.is_null() || out_blob.cbData == 0 {
        if !out_blob.pbData.is_null() {
            // SAFETY: Free empty allocation returned by `CryptUnprotectData`.
            unsafe {
                LocalFree(out_blob.pbData as HLOCAL);
            }
        }
        return Err("DPAPI decryption returned an empty payload.".into());
    }
    // SAFETY: `out_blob.pbData` owned by Win32; zeroized before `LocalFree`.
    let mut vec_out = Zeroizing::new(unsafe {
        let slice = std::slice::from_raw_parts_mut(out_blob.pbData, out_blob.cbData as usize);
        let copy = slice.to_vec();
        slice.fill(0);
        LocalFree(out_blob.pbData as HLOCAL);
        copy
    });
    let _ = &mut vec_out;
    Ok(vec_out)
}

struct NcryptGuard(usize);
impl Drop for NcryptGuard {
    fn drop(&mut self) {
        if self.0 != 0 {
            // SAFETY: Valid non-zero CNG handle closed once on Drop.
            unsafe {
                let _ = NCryptFreeObject(self.0);
            }
        }
    }
}

struct PersistedKeyRollbackGuard {
    handle: NCRYPT_KEY_HANDLE,
    delete_on_drop: bool,
}

impl Drop for PersistedKeyRollbackGuard {
    fn drop(&mut self) {
        if self.handle == 0 {
            return;
        }
        // SAFETY: Valid persisted CNG key handle; deletes key cleanly if enrollment failed mid-way.
        unsafe {
            if self.delete_on_drop {
                if NCryptDeleteKey(self.handle, 0) != 0 {
                    let _ = NCryptFreeObject(self.handle);
                }
            } else {
                let _ = NCryptFreeObject(self.handle);
            }
        }
    }
}

fn set_window_handle_prop(key: NCRYPT_KEY_HANDLE, hwnd: isize) {
    if hwnd == 0 {
        return;
    }
    let raw_hwnd = hwnd as usize;
    let bytes = raw_hwnd.to_ne_bytes();
    // SAFETY: `NCRYPT_WINDOW_HANDLE_PROPERTY` expects pointer-sized HWND bytes in native endianness.
    unsafe {
        let _ = NCryptSetProperty(
            key,
            NCRYPT_WINDOW_HANDLE_PROPERTY,
            bytes.as_ptr(),
            bytes.len() as u32,
            0,
        );
    }
}

fn apply_hello_key_security_policy(key: NCRYPT_KEY_HANDLE, hwnd: isize) -> Result<(), String> {
    set_window_handle_prop(key, hwnd);

    // Forbid exporting the persisted RSA private key from CNG storage.
    let export_policy: u32 = 0;
    let export_bytes = export_policy.to_le_bytes();
    // SAFETY: `NCRYPT_EXPORT_POLICY_PROPERTY` takes a 4-byte DWORD flag mask (`0` = non-exportable).
    let hr = unsafe {
        NCryptSetProperty(
            key,
            NCRYPT_EXPORT_POLICY_PROPERTY,
            export_bytes.as_ptr(),
            export_bytes.len() as u32,
            NCRYPT_PERSIST_FLAG,
        )
    };
    if hr != 0 {
        return Err(format!(
            "NCryptSetProperty(Export Policy) failed: 0x{hr:08x}"
        ));
    }

    // Bind OS-level user consent (`NCRYPT_UI_PROTECT_KEY_FLAG`) so background processes cannot
    // perform silent decryption (`NTE_SILENT_CONTEXT` if `NCRYPT_SILENT_FLAG` is attempted).
    let title = to_wide_nul("NullKey Vault Protection");
    let friendly = to_wide_nul("NullKey Windows Hello Unlock Key");
    let description = to_wide_nul("Confirm access to unwrap your NullKey vault quick-unlock key.");
    let ui_policy = NCRYPT_UI_POLICY {
        dwVersion: 1,
        dwFlags: NCRYPT_UI_PROTECT_KEY_FLAG,
        pszCreationTitle: title.as_ptr(),
        pszFriendlyName: friendly.as_ptr(),
        pszDescription: description.as_ptr(),
    };
    // SAFETY: All `PCWSTR` fields outlive this call and `ui_policy` is plain C-layout data.
    let hr = unsafe {
        NCryptSetProperty(
            key,
            NCRYPT_UI_POLICY_PROPERTY,
            (&ui_policy as *const NCRYPT_UI_POLICY).cast::<u8>(),
            std::mem::size_of::<NCRYPT_UI_POLICY>() as u32,
            NCRYPT_PERSIST_FLAG,
        )
    };
    if hr != 0 {
        return Err(format!("NCryptSetProperty(UI Policy) failed: 0x{hr:08x}"));
    }
    Ok(())
}

pub fn hello_enroll_slot(
    hwnd: isize,
    slot_id: &str,
    pepper: &[u8],
    salt: &[u8; 32],
) -> Result<(Vec<u8>, Zeroizing<[u8; 32]>), String> {
    hello_verify_user(
        hwnd,
        "Verify Windows Hello to enable Quick-Unlock for NullKey",
    )?;

    let raw_secret = Zeroizing::new(
        random_bytes::<32>().map_err(|e| format!("CSPRNG error generating hello secret: {e}"))?,
    );
    let entropy = hello_dpapi_entropy(pepper, salt, slot_id)?;

    let mut prov: NCRYPT_PROV_HANDLE = 0;
    // SAFETY: `MS_KEY_STORAGE_PROVIDER` is valid NUL-terminated static PCWSTR.
    let hr = unsafe { NCryptOpenStorageProvider(&mut prov, MS_KEY_STORAGE_PROVIDER, 0) };
    if hr != 0 {
        return Err(format!("NCryptOpenStorageProvider failed: 0x{hr:08x}"));
    }
    let _prov_guard = NcryptGuard(prov);

    let key_name = hello_ksp_key_name(slot_id);
    let mut key: NCRYPT_KEY_HANDLE = 0;
    // SAFETY: Creating persisted RSA key in current-user KSP; rolled back on error.
    let hr = unsafe {
        NCryptCreatePersistedKey(
            prov,
            &mut key,
            NCRYPT_RSA_ALGORITHM,
            key_name.as_ptr(),
            0,
            NCRYPT_OVERWRITE_KEY_FLAG,
        )
    };
    if hr != 0 {
        return Err(format!("NCryptCreatePersistedKey failed: 0x{hr:08x}"));
    }
    let mut key_guard = PersistedKeyRollbackGuard {
        handle: key,
        delete_on_drop: true,
    };

    apply_hello_key_security_policy(key, hwnd)?;

    // SAFETY: Finalizing newly created key handle with UI Policy and Export Policy bound.
    let hr = unsafe { NCryptFinalizeKey(key, 0) };
    if hr != 0 {
        return Err(format!("NCryptFinalizeKey failed: 0x{hr:08x}"));
    }

    let padding = BCRYPT_OAEP_PADDING_INFO {
        pszAlgId: BCRYPT_SHA256_ALGORITHM,
        pbLabel: ptr::null_mut(),
        cbLabel: 0,
    };
    let mut cb_out: u32 = 0;
    // SAFETY: Query required RSA OAEP ciphertext size first.
    let hr = unsafe {
        NCryptEncrypt(
            key,
            raw_secret.as_ptr(),
            raw_secret.len() as u32,
            (&padding as *const BCRYPT_OAEP_PADDING_INFO).cast(),
            ptr::null_mut(),
            0,
            &mut cb_out,
            NCRYPT_PAD_OAEP_FLAG,
        )
    };
    if hr != 0 || cb_out == 0 {
        return Err(format!("NCryptEncrypt size query failed: 0x{hr:08x}"));
    }
    let mut ksp_ct = vec![0u8; cb_out as usize];
    // SAFETY: Encrypting 32-byte `raw_secret` using RSA-2048 OAEP-SHA256.
    let hr = unsafe {
        NCryptEncrypt(
            key,
            raw_secret.as_ptr(),
            raw_secret.len() as u32,
            (&padding as *const BCRYPT_OAEP_PADDING_INFO).cast(),
            ksp_ct.as_mut_ptr(),
            cb_out,
            &mut cb_out,
            NCRYPT_PAD_OAEP_FLAG,
        )
    };
    if hr != 0 {
        return Err(format!("NCryptEncrypt failed: 0x{hr:08x}"));
    }
    ksp_ct.truncate(cb_out as usize);

    let wrapped = dpapi_protect(&ksp_ct, entropy.as_ref())?;
    key_guard.delete_on_drop = false;
    Ok((wrapped, raw_secret))
}

pub fn hello_unwrap_slot(
    hwnd: isize,
    slot_id: &str,
    credential_blob: &[u8],
    pepper: &[u8],
    salt: &[u8; 32],
) -> Result<Zeroizing<[u8; 32]>, String> {
    hello_verify_user(hwnd, "Verify Windows Hello to unlock your NullKey Vault")?;
    let entropy = hello_dpapi_entropy(pepper, salt, slot_id)?;
    let ksp_ct = dpapi_unprotect(credential_blob, entropy.as_ref())?;

    let mut prov: NCRYPT_PROV_HANDLE = 0;
    // SAFETY: Valid provider name.
    let hr = unsafe { NCryptOpenStorageProvider(&mut prov, MS_KEY_STORAGE_PROVIDER, 0) };
    if hr != 0 {
        return Err(format!("NCryptOpenStorageProvider failed: 0x{hr:08x}"));
    }
    let _prov_guard = NcryptGuard(prov);

    let key_name = hello_ksp_key_name(slot_id);
    let mut key: NCRYPT_KEY_HANDLE = 0;
    // SAFETY: Opens persisted KSP key cleanly (never `NCRYPT_SILENT_FLAG`, so OS UI Policy prompt triggers).
    let hr = unsafe { NCryptOpenKey(prov, &mut key, key_name.as_ptr(), 0, 0) };
    if hr != 0 {
        return Err("Windows Hello vault key not found (slot may have been revoked or created on another PC).".into());
    }
    let _key_guard = NcryptGuard(key);
    set_window_handle_prop(key, hwnd);

    let padding = BCRYPT_OAEP_PADDING_INFO {
        pszAlgId: BCRYPT_SHA256_ALGORITHM,
        pbLabel: ptr::null_mut(),
        cbLabel: 0,
    };
    let mut cb_pt: u32 = 0;
    // SAFETY: Query decrypted plaintext size.
    let hr = unsafe {
        NCryptDecrypt(
            key,
            ksp_ct.as_ptr(),
            ksp_ct.len() as u32,
            (&padding as *const BCRYPT_OAEP_PADDING_INFO).cast(),
            ptr::null_mut(),
            0,
            &mut cb_pt,
            NCRYPT_PAD_OAEP_FLAG,
        )
    };
    if hr != 0 || cb_pt == 0 {
        return Err(format!("NCryptDecrypt size query failed: 0x{hr:08x}"));
    }

    let mut pt = Zeroizing::new(vec![0u8; cb_pt as usize]);
    // SAFETY: Decrypt KSP ciphertext directly into Zeroizing buffer.
    let hr = unsafe {
        NCryptDecrypt(
            key,
            ksp_ct.as_ptr(),
            ksp_ct.len() as u32,
            (&padding as *const BCRYPT_OAEP_PADDING_INFO).cast(),
            pt.as_mut_ptr(),
            cb_pt,
            &mut cb_pt,
            NCRYPT_PAD_OAEP_FLAG,
        )
    };
    if hr != 0 {
        return Err(format!("NCryptDecrypt failed: 0x{hr:08x}"));
    }
    pt.truncate(cb_pt as usize);

    let arr: [u8; 32] = pt
        .as_slice()
        .try_into()
        .map_err(|_| "Unwrapped Windows Hello secret length invalid.".to_string())?;
    Ok(Zeroizing::new(arr))
}

pub fn hello_delete_slot_key(slot_id: &str) {
    let mut prov: NCRYPT_PROV_HANDLE = 0;
    // SAFETY: Best-effort cleanup of OS KSP key when slot is revoked.
    unsafe {
        if NCryptOpenStorageProvider(&mut prov, MS_KEY_STORAGE_PROVIDER, 0) != 0 {
            return;
        }
        let _prov_guard = NcryptGuard(prov);
        let key_name = hello_ksp_key_name(slot_id);
        let mut key: NCRYPT_KEY_HANDLE = 0;
        if NCryptOpenKey(prov, &mut key, key_name.as_ptr(), 0, 0) == 0 {
            // `NCryptDeleteKey` frees the handle automatically on success.
            if NCryptDeleteKey(key, 0) != 0 {
                let _ = NCryptFreeObject(key);
            }
        }
    }
}

// ---------- Native Win32 WebAuthn (`webauthn.dll`, CTAP2 `hmac-secret`) ----------

const WEBAUTHN_API_MIN_HMAC_SECRET: u32 = 4;
const WEBAUTHN_RP_ID: &str = "nullkey.local";
const WEBAUTHN_RP_NAME: &str = "NullKey Post-Quantum Vault";

#[repr(C)]
struct WebAuthnRpEntityInfo {
    dw_version: u32,
    pwsz_id: *const u16,
    pwsz_name: *const u16,
    pwsz_icon: *const u16,
}

#[repr(C)]
struct WebAuthnUserEntityInfo {
    dw_version: u32,
    cb_id: u32,
    pb_id: *mut u8,
    pwsz_name: *const u16,
    pwsz_icon: *const u16,
    pwsz_display_name: *const u16,
}

#[repr(C)]
struct WebAuthnClientData {
    dw_version: u32,
    cb_client_data_json: u32,
    pb_client_data_json: *mut u8,
    pwsz_hash_alg_id: *const u16,
}

#[repr(C)]
struct WebAuthnCoseCredParam {
    dw_version: u32,
    pwsz_credential_type: *const u16,
    l_alg: i32,
}

#[repr(C)]
struct WebAuthnCoseCredParams {
    c_credential_parameters: u32,
    p_credential_parameters: *mut WebAuthnCoseCredParam,
}

#[repr(C)]
struct WebAuthnCredential {
    dw_version: u32,
    cb_id: u32,
    pb_id: *mut u8,
    pwsz_credential_type: *const u16,
}

#[repr(C)]
struct WebAuthnCredentials {
    c_credentials: u32,
    p_credentials: *mut WebAuthnCredential,
}

#[repr(C)]
struct WebAuthnCredentialEx {
    dw_version: u32,
    cb_id: u32,
    pb_id: *mut u8,
    pwsz_credential_type: *const u16,
    dw_transports: u32,
}

#[repr(C)]
struct WebAuthnCredentialList {
    c_credentials: u32,
    pp_credentials: *mut *mut WebAuthnCredentialEx,
}

#[repr(C)]
struct WebAuthnExtension {
    pwsz_extension_identifier: *const u16,
    cb_extension: u32,
    pv_extension: *mut c_void,
}

#[repr(C)]
struct WebAuthnExtensions {
    c_extensions: u32,
    p_extensions: *mut WebAuthnExtension,
}

#[repr(C)]
struct WebAuthnMakeCredentialOptions {
    dw_version: u32, // 3
    dw_timeout_milliseconds: u32,
    credential_list: WebAuthnCredentials,
    extensions: WebAuthnExtensions,
    dw_authenticator_attachment: u32, // 2 = CROSS_PLATFORM
    b_require_resident_key: i32,
    dw_user_verification_requirement: u32,     // 2 = PREFERRED
    dw_attestation_conveyance_preference: u32, // 1 = NONE
    dw_flags: u32,
    p_cancellation_id: *mut c_void,
    p_exclude_credential_list: *mut WebAuthnCredentialList,
}

#[repr(C)]
struct WebAuthnHmacSecretSalt {
    cb_first: u32,
    pb_first: *mut u8,
    cb_second: u32,
    pb_second: *mut u8,
}

#[repr(C)]
struct WebAuthnCredWithHmacSecretSalt {
    cb_cred_id: u32,
    pb_cred_id: *mut u8,
    p_hmac_secret_salt: *mut WebAuthnHmacSecretSalt,
}

#[repr(C)]
struct WebAuthnHmacSecretSaltValues {
    p_global_hmac_salt: *mut WebAuthnHmacSecretSalt,
    c_cred_with_hmac_secret_salt_list: u32,
    p_cred_with_hmac_secret_salt_list: *mut WebAuthnCredWithHmacSecretSalt,
}

#[repr(C)]
struct WebAuthnGetAssertionOptions {
    dw_version: u32, // 6
    dw_timeout_milliseconds: u32,
    credential_list: WebAuthnCredentials,
    extensions: WebAuthnExtensions,
    dw_authenticator_attachment: u32,
    dw_user_verification_requirement: u32,
    dw_flags: u32,
    pwsz_u2f_app_id: *const u16,
    pb_u2f_app_id: *mut i32,
    p_cancellation_id: *mut c_void,
    p_allow_credential_list: *mut WebAuthnCredentialList,
    dw_cred_large_blob_operation: u32,
    cb_cred_large_blob: u32,
    pb_cred_large_blob: *mut u8,
    p_hmac_secret_salt_values: *mut WebAuthnHmacSecretSaltValues,
    b_browser_in_private_mode: i32,
}

#[repr(C)]
struct WebAuthnCredentialAttestation {
    dw_version: u32,
    pwsz_format_type: *const u16,
    cb_authenticator_data: u32,
    pb_authenticator_data: *mut u8,
    cb_attestation: u32,
    pb_attestation: *mut u8,
    dw_attestation_decode_type: u32,
    pv_attestation_decode: *mut c_void,
    cb_attestation_object: u32,
    pb_attestation_object: *mut u8,
    cb_credential_id: u32,
    pb_credential_id: *mut u8,
    extensions: WebAuthnExtensions,
    dw_used_transport: u32,
}

#[repr(C)]
struct WebAuthnAssertion {
    dw_version: u32,
    cb_authenticator_data: u32,
    pb_authenticator_data: *mut u8,
    cb_signature: u32,
    pb_signature: *mut u8,
    credential: WebAuthnCredential,
    cb_user_id: u32,
    pb_user_id: *mut u8,
    extensions: WebAuthnExtensions,
    cb_cred_large_blob: u32,
    pb_cred_large_blob: *mut u8,
    dw_cred_large_blob_status: u32,
    p_hmac_secret: *mut WebAuthnHmacSecretSalt,
    dw_used_transport: u32,
}

#[link(name = "webauthn")]
unsafe extern "system" {
    fn WebAuthNGetApiVersionNumber() -> u32;
    fn WebAuthNAuthenticatorMakeCredential(
        hwnd: isize,
        p_rp_information: *const WebAuthnRpEntityInfo,
        p_user_information: *const WebAuthnUserEntityInfo,
        p_pub_key_cred_params: *const WebAuthnCoseCredParams,
        p_webauthn_client_data: *const WebAuthnClientData,
        p_options: *const WebAuthnMakeCredentialOptions,
        pp_attestation: *mut *mut WebAuthnCredentialAttestation,
    ) -> windows_sys::core::HRESULT;
    fn WebAuthNAuthenticatorGetAssertion(
        hwnd: isize,
        pwsz_rp_id: *const u16,
        p_webauthn_client_data: *const WebAuthnClientData,
        p_options: *const WebAuthnGetAssertionOptions,
        pp_assertion: *mut *mut WebAuthnAssertion,
    ) -> windows_sys::core::HRESULT;
    fn WebAuthNFreeCredentialAttestation(p_attestation: *mut WebAuthnCredentialAttestation);
    fn WebAuthNFreeAssertion(p_assertion: *mut WebAuthnAssertion);
}

pub fn fido2_is_available() -> bool {
    // SAFETY: Pure query function exported by `webauthn.dll` on Windows 10+.
    unsafe { WebAuthNGetApiVersionNumber() >= WEBAUTHN_API_MIN_HMAC_SECRET }
}

fn build_client_data_json(typ: &str, challenge: &[u8]) -> Result<Vec<u8>, String> {
    let payload = serde_json::json!({
        "type": typ,
        "challenge": URL_SAFE_NO_PAD.encode(challenge),
        "origin": format!("https://{WEBAUTHN_RP_ID}"),
    });
    serde_json::to_vec(&payload).map_err(|e| format!("clientData serialize error: {e}"))
}

pub fn fido2_enroll_credential(hwnd: isize, label: &str, slot_id: &str) -> Result<Vec<u8>, String> {
    if !fido2_is_available() {
        return Err(
            "Windows WebAuthn API v4+ (hmac-secret) is not available on this OS build.".into(),
        );
    }

    let challenge = random_bytes::<32>().map_err(|e| e.to_string())?;
    let mut client_json = build_client_data_json("webauthn.create", &challenge)?;
    let rp_id = to_wide_nul(WEBAUTHN_RP_ID);
    let rp_name = to_wide_nul(WEBAUTHN_RP_NAME);
    let user_name = to_wide_nul("vault-owner@nullkey.local");
    let display_name = to_wide_nul(label);
    let mut user_id = slot_id.as_bytes().to_vec();
    user_id.truncate(64);
    let sha256_alg = to_wide_nul("SHA-256");
    let cred_type = to_wide_nul("public-key");
    let hmac_ext_id = to_wide_nul("hmac-secret");

    let rp = WebAuthnRpEntityInfo {
        dw_version: 1,
        pwsz_id: rp_id.as_ptr(),
        pwsz_name: rp_name.as_ptr(),
        pwsz_icon: ptr::null(),
    };
    let user = WebAuthnUserEntityInfo {
        dw_version: 1,
        cb_id: user_id.len() as u32,
        pb_id: user_id.as_mut_ptr(),
        pwsz_name: user_name.as_ptr(),
        pwsz_icon: ptr::null(),
        pwsz_display_name: display_name.as_ptr(),
    };
    let client_data = WebAuthnClientData {
        dw_version: 1,
        cb_client_data_json: client_json.len() as u32,
        pb_client_data_json: client_json.as_mut_ptr(),
        pwsz_hash_alg_id: sha256_alg.as_ptr(),
    };
    let mut cose_params = [
        WebAuthnCoseCredParam {
            dw_version: 1,
            pwsz_credential_type: cred_type.as_ptr(),
            l_alg: -7, // ES256
        },
        WebAuthnCoseCredParam {
            dw_version: 1,
            pwsz_credential_type: cred_type.as_ptr(),
            l_alg: -257, // RS256 fallback
        },
    ];
    let params = WebAuthnCoseCredParams {
        c_credential_parameters: cose_params.len() as u32,
        p_credential_parameters: cose_params.as_mut_ptr(),
    };
    let mut enable_hmac: i32 = 1;
    let mut exts = [WebAuthnExtension {
        pwsz_extension_identifier: hmac_ext_id.as_ptr(),
        cb_extension: std::mem::size_of::<i32>() as u32,
        pv_extension: (&mut enable_hmac as *mut i32).cast(),
    }];
    let options = WebAuthnMakeCredentialOptions {
        dw_version: 3,
        dw_timeout_milliseconds: 60_000,
        credential_list: WebAuthnCredentials {
            c_credentials: 0,
            p_credentials: ptr::null_mut(),
        },
        extensions: WebAuthnExtensions {
            c_extensions: exts.len() as u32,
            p_extensions: exts.as_mut_ptr(),
        },
        dw_authenticator_attachment: 2, // CROSS_PLATFORM USB/NFC/BLE FIDO2 token
        b_require_resident_key: 0,
        dw_user_verification_requirement: 2,     // PREFERRED
        dw_attestation_conveyance_preference: 1, // NONE
        dw_flags: 0,
        p_cancellation_id: ptr::null_mut(),
        p_exclude_credential_list: ptr::null_mut(),
    };

    let mut att_ptr: *mut WebAuthnCredentialAttestation = ptr::null_mut();
    // SAFETY: All pointers live cleanly across synchronous Win32 WebAuthn prompt.
    let hr = unsafe {
        WebAuthNAuthenticatorMakeCredential(
            hwnd,
            &rp,
            &user,
            &params,
            &client_data,
            &options,
            &mut att_ptr,
        )
    };
    if hr != 0 || att_ptr.is_null() {
        return Err(format!(
            "FIDO2 key registration canceled or failed (HRESULT 0x{hr:08x})."
        ));
    }

    struct AttGuard(*mut WebAuthnCredentialAttestation);
    impl Drop for AttGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { WebAuthNFreeCredentialAttestation(self.0) };
            }
        }
    }
    let _guard = AttGuard(att_ptr);

    // SAFETY: `att_ptr` is valid & non-null until `_guard` drops.
    let att = unsafe { &*att_ptr };
    let mut hmac_ok = false;
    if att.extensions.c_extensions > 0 && !att.extensions.p_extensions.is_null() {
        let out_exts = unsafe {
            std::slice::from_raw_parts(
                att.extensions.p_extensions,
                att.extensions.c_extensions as usize,
            )
        };
        for ext in out_exts {
            if ext.cb_extension == 4 && !ext.pv_extension.is_null() {
                let flag = unsafe { *(ext.pv_extension as *const i32) };
                if flag != 0 {
                    hmac_ok = true;
                }
            }
        }
    }
    if !hmac_ok {
        return Err(
            "Security key does not support the FIDO2 'hmac-secret' extension required for vault unlock."
                .into(),
        );
    }
    if att.cb_credential_id == 0 || att.pb_credential_id.is_null() {
        return Err("FIDO2 authenticator returned an empty credentialId.".into());
    }

    let cred_id = unsafe {
        std::slice::from_raw_parts(att.pb_credential_id, att.cb_credential_id as usize).to_vec()
    };
    Ok(cred_id)
}

pub fn fido2_assert_hmac_secret(
    hwnd: isize,
    credential_id: &[u8],
    salt: &[u8; 32],
) -> Result<Zeroizing<[u8; 32]>, String> {
    if !fido2_is_available() {
        return Err("Windows WebAuthn API v4+ (hmac-secret) is not available.".into());
    }
    let challenge = random_bytes::<32>().map_err(|e| e.to_string())?;
    let mut client_json = build_client_data_json("webauthn.get", &challenge)?;
    let rp_id = to_wide_nul(WEBAUTHN_RP_ID);
    let sha256_alg = to_wide_nul("SHA-256");
    let cred_type = to_wide_nul("public-key");
    let mut cred_bytes = credential_id.to_vec();
    let mut salt_buf = *salt;

    let mut cred = WebAuthnCredential {
        dw_version: 1,
        cb_id: cred_bytes.len() as u32,
        pb_id: cred_bytes.as_mut_ptr(),
        pwsz_credential_type: cred_type.as_ptr(),
    };
    let mut global_salt = WebAuthnHmacSecretSalt {
        cb_first: salt_buf.len() as u32,
        pb_first: salt_buf.as_mut_ptr(),
        cb_second: 0,
        pb_second: ptr::null_mut(),
    };
    let mut salt_vals = WebAuthnHmacSecretSaltValues {
        p_global_hmac_salt: &mut global_salt,
        c_cred_with_hmac_secret_salt_list: 0,
        p_cred_with_hmac_secret_salt_list: ptr::null_mut(),
    };
    let client_data = WebAuthnClientData {
        dw_version: 1,
        cb_client_data_json: client_json.len() as u32,
        pb_client_data_json: client_json.as_mut_ptr(),
        pwsz_hash_alg_id: sha256_alg.as_ptr(),
    };
    let options = WebAuthnGetAssertionOptions {
        dw_version: 6,
        dw_timeout_milliseconds: 60_000,
        credential_list: WebAuthnCredentials {
            c_credentials: 1,
            p_credentials: &mut cred,
        },
        extensions: WebAuthnExtensions {
            c_extensions: 0,
            p_extensions: ptr::null_mut(),
        },
        dw_authenticator_attachment: 2, // CROSS_PLATFORM
        dw_user_verification_requirement: 2,
        dw_flags: 0,
        pwsz_u2f_app_id: ptr::null(),
        pb_u2f_app_id: ptr::null_mut(),
        p_cancellation_id: ptr::null_mut(),
        p_allow_credential_list: ptr::null_mut(),
        dw_cred_large_blob_operation: 0,
        cb_cred_large_blob: 0,
        pb_cred_large_blob: ptr::null_mut(),
        p_hmac_secret_salt_values: &mut salt_vals,
        b_browser_in_private_mode: 0,
    };

    let mut assertion_ptr: *mut WebAuthnAssertion = ptr::null_mut();
    // SAFETY: All pointers remain valid through synchronous Win32 assertion call.
    let hr = unsafe {
        WebAuthNAuthenticatorGetAssertion(
            hwnd,
            rp_id.as_ptr(),
            &client_data,
            &options,
            &mut assertion_ptr,
        )
    };
    if hr != 0 || assertion_ptr.is_null() {
        return Err(format!(
            "FIDO2 authentication canceled or failed (HRESULT 0x{hr:08x})."
        ));
    }

    struct AssertionGuard(*mut WebAuthnAssertion);
    impl Drop for AssertionGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { WebAuthNFreeAssertion(self.0) };
            }
        }
    }
    let _guard = AssertionGuard(assertion_ptr);

    // SAFETY: `assertion_ptr` valid and `dw_version >= 3` populates `p_hmac_secret`.
    let assertion = unsafe { &*assertion_ptr };
    if assertion.dw_version < 3 || assertion.p_hmac_secret.is_null() {
        return Err("FIDO2 token did not return an hmac-secret output.".into());
    }
    let hmac_out = unsafe { &*assertion.p_hmac_secret };
    if hmac_out.cb_first != 32 || hmac_out.pb_first.is_null() {
        return Err("FIDO2 hmac-secret length invalid (expected 32 bytes).".into());
    }
    let bytes: [u8; 32] = unsafe { std::slice::from_raw_parts(hmac_out.pb_first, 32) }
        .try_into()
        .map_err(|_| "FIDO2 hmac-secret conversion failed.".to_string())?;
    Ok(Zeroizing::new(bytes))
}
