use getrandom::SysRng;
use getrandom::rand_core::{TryRng, UnwrapErr};
use subtle::ConstantTimeEq;

use crate::error::{CryptoError, Result};

/// Generate `N` cryptographically secure random bytes from the OS CSPRNG.
pub fn random_bytes<const N: usize>() -> Result<[u8; N]> {
    let mut buf = [0u8; N];
    SysRng
        .try_fill_bytes(&mut buf)
        .map_err(|e| CryptoError::Rng(e.to_string()))?;
    Ok(buf)
}

/// Return an `UnwrapErr(SysRng)` adapter for `rand_core`-based APIs.
pub fn os_rng() -> UnwrapErr<SysRng> {
    UnwrapErr(SysRng)
}

/// Constant-time slice equality check.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

#[cfg(windows)]
fn page_lock_counts() -> &'static std::sync::Mutex<std::collections::HashMap<usize, usize>> {
    static COUNTS: std::sync::OnceLock<std::sync::Mutex<std::collections::HashMap<usize, usize>>> =
        std::sync::OnceLock::new();
    COUNTS.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

#[cfg(windows)]
fn page_range(ptr: usize, len: usize) -> Option<(usize, usize)> {
    const PAGE_SIZE: usize = 4096;
    if len == 0 {
        return None;
    }
    let start_page = ptr / PAGE_SIZE;
    let end_addr = ptr.checked_add(len - 1)?;
    let end_page = end_addr / PAGE_SIZE;
    Some((start_page, end_page))
}

/// Best-effort OS memory locking to keep sensitive key pages out of swap/pagefile.
/// Tracks per-page refcounts on Windows so dropping one secret never unlocks another secret
/// sharing the same 4 KiB heap page (`BUG-028`).
///
/// Safety: Caller only locks owned, valid memory backed by `ptr..ptr+len`.
#[cfg(windows)]
#[allow(unsafe_code)]
pub fn lock_slice(bytes: &[u8]) -> bool {
    let Some((start_page, end_page)) = page_range(bytes.as_ptr() as usize, bytes.len()) else {
        return true;
    };
    let Ok(mut counts) = page_lock_counts().lock() else {
        return false;
    };
    let mut ok = true;
    for page in start_page..=end_page {
        let entry = counts.entry(page).or_insert(0);
        if *entry == 0 {
            let page_addr = (page * 4096) as *const core::ffi::c_void;
            // SAFETY: Page belongs to the valid slice `bytes`; `VirtualLock` only pins working set pages.
            let locked =
                unsafe { windows_sys::Win32::System::Memory::VirtualLock(page_addr, 4096) != 0 };
            if locked {
                *entry = 1;
            } else {
                ok = false;
            }
        } else {
            *entry += 1;
        }
    }
    ok
}

#[cfg(windows)]
#[allow(unsafe_code)]
pub fn unlock_slice(bytes: &[u8]) -> bool {
    let Some((start_page, end_page)) = page_range(bytes.as_ptr() as usize, bytes.len()) else {
        return true;
    };
    let Ok(mut counts) = page_lock_counts().lock() else {
        return false;
    };
    let mut ok = true;
    for page in start_page..=end_page {
        if let Some(cnt) = counts.get_mut(&page) {
            if *cnt > 1 {
                *cnt -= 1;
            } else {
                counts.remove(&page);
                let page_addr = (page * 4096) as *const core::ffi::c_void;
                // SAFETY: Last refcount dropped for this previously `VirtualLock`ed page.
                if unsafe {
                    windows_sys::Win32::System::Memory::VirtualUnlock(page_addr, 4096) == 0
                } {
                    ok = false;
                }
            }
        }
    }
    ok
}

#[cfg(not(windows))]
pub fn lock_slice(_bytes: &[u8]) -> bool {
    false
}

#[cfg(not(windows))]
pub fn unlock_slice(_bytes: &[u8]) -> bool {
    false
}
