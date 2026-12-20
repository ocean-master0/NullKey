use std::path::{Path, PathBuf};

/// Restrict file permissions to the current owner (Unix `0600`, Windows protected DACL).
/// Returns `true` when ACL/mode hardening succeeded, `false` if unsupported on filesystem.
pub fn restrict_file_to_owner(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).is_ok()
    }
    #[cfg(windows)]
    {
        windows_restrict_file(path)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = path;
        false
    }
}

/// Atomically replace `dest_path` from `staging_path` without deleting an existing
/// destination before rename succeeds, restoring any prior destination on error
/// and hardening owner ACLs (`BUG-034`).
pub fn replace_file_safely(staging_path: &Path, dest_path: &Path) -> std::io::Result<()> {
    let backup = PathBuf::from(format!(
        "{}.bak_swap.{}",
        dest_path.display(),
        uuid::Uuid::new_v4()
    ));
    let moved_existing = if dest_path.exists() {
        if let Err(err) = std::fs::rename(dest_path, &backup) {
            let _ = std::fs::remove_file(staging_path);
            return Err(err);
        }
        true
    } else {
        false
    };

    if let Err(err) = std::fs::rename(staging_path, dest_path) {
        let _ = std::fs::remove_file(staging_path);
        if moved_existing {
            let _ = std::fs::rename(&backup, dest_path);
        }
        return Err(err);
    }

    if moved_existing {
        let _ = std::fs::remove_file(&backup);
    }
    let _ = restrict_file_to_owner(dest_path);
    Ok(())
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn windows_restrict_file(path: &Path) -> bool {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
    use windows_sys::Win32::Security::{
        DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
        SetFileSecurityW,
    };

    const SDDL_REVISION_1: u32 = 1;
    // Protected DACL: Owner (OW), SYSTEM (SY), Built-in Admins (BA) get Full Access only.
    let sddl: Vec<u16> = OsStr::new("D:P(A;;FA;;;OW)(A;;FA;;;SY)(A;;FA;;;BA)\0")
        .encode_wide()
        .collect();
    let mut wide_path: Vec<u16> = path.as_os_str().encode_wide().collect();
    wide_path.push(0);

    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // SAFETY: `sddl` and `wide_path` are NUL-terminated UTF-16 buffers; `sd` is freed with `LocalFree`.
    unsafe {
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            std::ptr::null_mut(),
        ) == 0
            || sd.is_null()
        {
            return false;
        }
        let ok = SetFileSecurityW(
            wide_path.as_ptr(),
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            sd,
        ) != 0;
        LocalFree(sd);
        ok
    }
}
