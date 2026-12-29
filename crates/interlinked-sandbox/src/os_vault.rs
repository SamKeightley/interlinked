//! Quarantined OS-native secret sealing HAL (`Track A.2` / Invariant `IDB-01`).
//!
//! - **Windows (`crypt32.dll`):** Hardware/user-profile-bound Win32 DPAPI (`CryptProtectData` &
//!   `CryptUnprotectData` with `CRYPTPROTECT_UI_FORBIDDEN` and caller scope entropy), wiping and
//!   freeing Win32 `LocalAlloc` buffers via RAII guards.
//! - **Unix (`macos` / `linux`):** Mode `0600` machine-local random 256-bit key file coupled with
//!   domain-separated SHA-256 stream encryption and constant-time MAC verification.

use std::fs;
use std::io;
use std::path::Path;

use interlinked_core::CoreError;

const VAULT_FILE_MAGIC: &[u8; 8] = b"ILVLT01\0";

/// Seals `plaintext` bytes using the host OS user-bound credential protector bound to `scope`.
pub fn os_seal_secret(scope: &str, plaintext: &[u8]) -> Result<Vec<u8>, CoreError> {
    if plaintext.is_empty() {
        return Err(CoreError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            "cannot seal empty secret payload",
        )));
    }

    #[cfg(windows)]
    {
        dpapi_impl::protect(scope.as_bytes(), plaintext)
    }

    #[cfg(not(windows))]
    {
        unix_seal_impl::protect(scope.as_bytes(), plaintext)
    }
}

/// Unseals `ciphertext` bytes previously produced by [`os_seal_secret`] under matching `scope`.
pub fn os_unseal_secret(scope: &str, ciphertext: &[u8]) -> Result<Vec<u8>, CoreError> {
    if ciphertext.is_empty() {
        return Err(CoreError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            "cannot unseal empty ciphertext",
        )));
    }

    #[cfg(windows)]
    {
        dpapi_impl::unprotect(scope.as_bytes(), ciphertext)
    }

    #[cfg(not(windows))]
    {
        unix_seal_impl::unprotect(scope.as_bytes(), ciphertext)
    }
}

/// Atomically writes a magic-framed, OS-sealed vault blob to `path`.
pub fn save_sealed_vault_blob(path: &Path, scope: &str, plaintext: &[u8]) -> Result<(), CoreError> {
    let sealed = os_seal_secret(scope, plaintext)?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut framed = Vec::with_capacity(VAULT_FILE_MAGIC.len() + sealed.len());
    framed.extend_from_slice(VAULT_FILE_MAGIC);
    framed.extend_from_slice(&sealed);

    let tmp = path.with_extension("dpapi.tmp");
    fs::write(&tmp, &framed)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    }
    fs::rename(&tmp, path)?;
    Ok(())
}

/// Reads and unseals a magic-framed vault blob previously written by [`save_sealed_vault_blob`].
pub fn load_sealed_vault_blob(path: &Path, scope: &str) -> Result<Vec<u8>, CoreError> {
    let raw = fs::read(path)?;
    let Some(ciphertext) = raw.strip_prefix(VAULT_FILE_MAGIC) else {
        return Err(CoreError::Io(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid sealed vault blob magic header",
        )));
    };
    os_unseal_secret(scope, ciphertext)
}

#[cfg(windows)]
mod dpapi_impl {
    use std::ffi::c_void;
    use std::hint::black_box;
    use std::io;
    use std::ptr;

    use interlinked_core::CoreError;

    const CRYPTPROTECT_UI_FORBIDDEN: u32 = 0x1;

    #[repr(C)]
    struct DataBlob {
        cb_data: u32,
        pb_data: *mut u8,
    }

    // SAFETY: Matches Windows `crypt32.dll` (`dpapi.h`) and `kernel32.dll` (`winbase.h`) C ABI.
    #[allow(unsafe_code)]
    #[link(name = "crypt32")]
    unsafe extern "system" {
        fn CryptProtectData(
            p_data_in: *const DataBlob,
            sz_data_descr: *const u16,
            p_optional_entropy: *const DataBlob,
            pv_reserved: *mut c_void,
            p_prompt_struct: *const c_void,
            dw_flags: u32,
            p_data_out: *mut DataBlob,
        ) -> i32;
        fn CryptUnprotectData(
            p_data_in: *const DataBlob,
            ppsz_data_descr: *mut *mut u16,
            p_optional_entropy: *const DataBlob,
            pv_reserved: *mut c_void,
            p_prompt_struct: *const c_void,
            dw_flags: u32,
            p_data_out: *mut DataBlob,
        ) -> i32;
    }

    #[allow(unsafe_code)]
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn LocalFree(h_mem: *mut c_void) -> *mut c_void;
    }

    struct LocalBlobGuard {
        ptr: *mut u8,
        len: usize,
        zeroize_on_drop: bool,
    }

    #[allow(unsafe_code)]
    impl Drop for LocalBlobGuard {
        fn drop(&mut self) {
            if !self.ptr.is_null() {
                if self.zeroize_on_drop && self.len > 0 {
                    // SAFETY: `self.ptr` points to `self.len` heap bytes allocated by DPAPI.
                    let slice = unsafe { std::slice::from_raw_parts_mut(self.ptr, self.len) };
                    for b in slice {
                        *b = black_box(0);
                    }
                }
                // SAFETY: `self.ptr` was allocated by `CryptProtectData` / `CryptUnprotectData`
                // using `LocalAlloc` and must be released once via `LocalFree`.
                unsafe {
                    let _ = LocalFree(self.ptr.cast::<c_void>());
                }
            }
        }
    }

    #[allow(unsafe_code)]
    pub(super) fn protect(entropy: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, CoreError> {
        let in_len = u32::try_from(plaintext.len()).map_err(|_| {
            CoreError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "secret exceeds u32 DPAPI limit",
            ))
        })?;
        let ent_len = u32::try_from(entropy.len()).unwrap_or(0);

        let in_blob = DataBlob {
            cb_data: in_len,
            pb_data: plaintext.as_ptr().cast_mut(),
        };
        let ent_blob = DataBlob {
            cb_data: ent_len,
            pb_data: entropy.as_ptr().cast_mut(),
        };
        let ent_ptr = if entropy.is_empty() {
            ptr::null()
        } else {
            &raw const ent_blob
        };
        let mut out_blob = DataBlob {
            cb_data: 0,
            pb_data: ptr::null_mut(),
        };

        // SAFETY: `in_blob` and optional `ent_blob` point to valid immutable byte slices for the
        // duration of the call; `out_blob` receives a `LocalAlloc`-backed ciphertext buffer.
        let ok = unsafe {
            CryptProtectData(
                &raw const in_blob,
                ptr::null(),
                ent_ptr,
                ptr::null_mut(),
                ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &raw mut out_blob,
            )
        };
        if ok == 0 || out_blob.pb_data.is_null() {
            return Err(CoreError::Io(io::Error::last_os_error()));
        }
        let guard = LocalBlobGuard {
            ptr: out_blob.pb_data,
            len: out_blob.cb_data as usize,
            zeroize_on_drop: false,
        };
        // SAFETY: `guard.ptr` points to `guard.len` valid bytes returned by `CryptProtectData`.
        let bytes = unsafe { std::slice::from_raw_parts(guard.ptr, guard.len) }.to_vec();
        Ok(bytes)
    }

    #[allow(unsafe_code)]
    pub(super) fn unprotect(entropy: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, CoreError> {
        let in_len = u32::try_from(ciphertext.len()).map_err(|_| {
            CoreError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "ciphertext exceeds u32 DPAPI limit",
            ))
        })?;
        let ent_len = u32::try_from(entropy.len()).unwrap_or(0);

        let in_blob = DataBlob {
            cb_data: in_len,
            pb_data: ciphertext.as_ptr().cast_mut(),
        };
        let ent_blob = DataBlob {
            cb_data: ent_len,
            pb_data: entropy.as_ptr().cast_mut(),
        };
        let ent_ptr = if entropy.is_empty() {
            ptr::null()
        } else {
            &raw const ent_blob
        };
        let mut out_blob = DataBlob {
            cb_data: 0,
            pb_data: ptr::null_mut(),
        };

        // SAFETY: `in_blob` and optional `ent_blob` point to valid immutable byte slices;
        // `out_blob` receives a `LocalAlloc`-backed plaintext buffer wiped & freed by `guard`.
        let ok = unsafe {
            CryptUnprotectData(
                &raw const in_blob,
                ptr::null_mut(),
                ent_ptr,
                ptr::null_mut(),
                ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &raw mut out_blob,
            )
        };
        if ok == 0 || out_blob.pb_data.is_null() {
            return Err(CoreError::Io(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "DPAPI CryptUnprotectData failed (scope mismatch or tampered ciphertext)",
            )));
        }
        let guard = LocalBlobGuard {
            ptr: out_blob.pb_data,
            len: out_blob.cb_data as usize,
            zeroize_on_drop: true,
        };
        // SAFETY: `guard.ptr` points to `guard.len` valid bytes returned by `CryptUnprotectData`.
        let bytes = unsafe { std::slice::from_raw_parts(guard.ptr, guard.len) }.to_vec();
        Ok(bytes)
    }
}

#[cfg(not(windows))]
mod unix_seal_impl {
    use std::fs::{self, File};
    use std::io::{self, Read};
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;

    use interlinked_core::CoreError;
    use interlinked_core::sha256::sha256_bytes;

    fn load_or_create_machine_key() -> Result<[u8; 32], CoreError> {
        let base = std::env::var_os("HOME")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        let dir = base.join(".interlinked");
        fs::create_dir_all(&dir)?;
        let key_path = dir.join(".vault.master.key");
        if let Ok(existing) = fs::read(&key_path)
            && existing.len() == 32
        {
            let mut key = [0u8; 32];
            key.copy_from_slice(&existing);
            return Ok(key);
        }
        let mut key = [0u8; 32];
        File::open("/dev/urandom")?.read_exact(&mut key)?;
        fs::write(&key_path, key)?;
        let _ = fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600));
        Ok(key)
    }

    pub(super) fn protect(entropy: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, CoreError> {
        let key = load_or_create_machine_key()?;
        let mut nonce = [0u8; 16];
        File::open("/dev/urandom")?.read_exact(&mut nonce)?;

        let mut ct = plaintext.to_vec();
        xor_keystream(&key, &nonce, entropy, &mut ct);
        let tag = compute_mac(&key, &nonce, entropy, &ct);

        let mut out = Vec::with_capacity(16 + 32 + ct.len());
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&tag);
        out.extend_from_slice(&ct);
        Ok(out)
    }

    pub(super) fn unprotect(entropy: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, CoreError> {
        if ciphertext.len() <= 48 {
            return Err(CoreError::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                "sealed unix secret shorter than header",
            )));
        }
        let key = load_or_create_machine_key()?;
        let nonce = &ciphertext[..16];
        let tag = &ciphertext[16..48];
        let mut body = ciphertext[48..].to_vec();
        let expected = compute_mac(&key, nonce, entropy, &body);
        let mut diff = 0u8;
        for (a, b) in tag.iter().zip(expected.iter()) {
            diff |= a ^ b;
        }
        if diff != 0 {
            return Err(CoreError::Io(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "sealed secret MAC verification failed",
            )));
        }
        xor_keystream(&key, nonce, entropy, &mut body);
        Ok(body)
    }

    fn xor_keystream(key: &[u8; 32], nonce: &[u8], entropy: &[u8], buf: &mut [u8]) {
        for (counter, chunk) in buf.chunks_mut(32).enumerate() {
            let mut block_in = Vec::with_capacity(64 + entropy.len());
            block_in.extend_from_slice(b"interlinked.vault.stream.v1\0");
            block_in.extend_from_slice(key);
            block_in.extend_from_slice(nonce);
            block_in.extend_from_slice(&(counter as u64).to_le_bytes());
            block_in.extend_from_slice(entropy);
            let stream = sha256_bytes(&block_in);
            for (dst, mask) in chunk.iter_mut().zip(stream.iter()) {
                *dst ^= *mask;
            }
        }
    }

    fn compute_mac(key: &[u8; 32], nonce: &[u8], entropy: &[u8], ct: &[u8]) -> [u8; 32] {
        let mut mac_in = Vec::with_capacity(64 + entropy.len() + ct.len());
        mac_in.extend_from_slice(b"interlinked.vault.mac.v1\0");
        mac_in.extend_from_slice(key);
        mac_in.extend_from_slice(nonce);
        mac_in.extend_from_slice(&(entropy.len() as u64).to_le_bytes());
        mac_in.extend_from_slice(entropy);
        mac_in.extend_from_slice(ct);
        sha256_bytes(&mac_in)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn os_seal_and_unseal_roundtrip_and_reject_scope_mismatch_or_tamper() {
        let secret = b"oauth-pkce-refresh-secret-991122";
        let sealed = os_seal_secret("interlinked.broker.acct1", secret).unwrap();
        assert_ne!(sealed, secret);

        let opened = os_unseal_secret("interlinked.broker.acct1", &sealed).unwrap();
        assert_eq!(opened, secret);

        assert!(os_unseal_secret("interlinked.broker.wrong_scope", &sealed).is_err());

        let mut tampered = sealed;
        if let Some(last) = tampered.last_mut() {
            *last ^= 0xFF;
        }
        assert!(os_unseal_secret("interlinked.broker.acct1", &tampered).is_err());
    }

    #[test]
    fn sealed_vault_file_persistence_roundtrip() {
        let tmp = std::env::temp_dir().join(format!(
            "interlinked-vault-test-{}.dpapi",
            std::process::id()
        ));
        let payload = b"binary-tlv-vault-payload";
        save_sealed_vault_blob(&tmp, "vault.v1", payload).unwrap();
        let restored = load_sealed_vault_blob(&tmp, "vault.v1").unwrap();
        let _ = fs::remove_file(&tmp);
        assert_eq!(restored, payload);
    }
}
