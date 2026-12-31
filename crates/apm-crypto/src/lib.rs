//! Pure-Rust classical, post-quantum, and legacy V1 cryptographic primitives.
//! Zero I/O and zero network dependencies by design.

pub mod aead;
pub mod blind_index;
pub mod envelope;
pub mod error;
pub mod file_cipher;
pub mod gateway_wire;
pub mod kdf;
pub mod legacy;
pub mod memlock;
pub mod nkfile2;
pub mod pqc;
pub mod shamir;

pub use error::{CryptoError, Result};

use std::ops::Deref;

use zeroize::{Zeroize, Zeroizing};

use crate::aead::{domains::CTX_HARDWARE_UNLOCK, xchacha_decrypt, xchacha_encrypt};
use crate::envelope::{open_pq_envelope, seal_pq_envelope};
use crate::kdf::{Argon2ParamsConfig, derive_master_kek, hkdf_sha3_256, validate_argon2_bounds};
use crate::memlock::{lock_slice, random_bytes, unlock_slice};
use crate::pqc::{HybridKemKeypair, HybridKemPublicKey, HybridSigningKeypair, HybridVerifyingKey};

pub const CRYPTO_FORMAT_VERSION: u8 = 3;
pub const ENVELOPE_FORMAT_VERSION: u8 = 4;

/// Persisted `vault_keys` payload ready for SQLite storage.
#[derive(Debug, Clone)]
pub struct SealedVaultKeyring {
    pub kdf_algorithm: String,
    pub kdf_params_json: String,
    pub wrapped_dek_kek: Vec<u8>,
    pub mlkem1024_pk: Vec<u8>,
    pub x25519_pk: Vec<u8>,
    pub wrapped_pq_sk: Vec<u8>,
    pub mldsa65_vk: Vec<u8>,
    pub ed25519_vk: Vec<u8>,
    pub wrapped_sig_sk: Vec<u8>,
    pub wrapped_dek_pq: Vec<u8>,
    pub pwd_wrap_epoch: u64,
    pub dek_epoch: u64,
}

/// Heap-pinned, memory-locked, zeroized 32-byte key (`BUG-051`) whose virtual address remains
/// stable across struct moves of `UnlockedVaultKeys` / `VaultSession`.
pub struct PinnedSecret32(Box<[u8; 32]>);

impl PinnedSecret32 {
    pub fn new(mut raw: [u8; 32]) -> Self {
        let boxed = Box::new(raw);
        raw.zeroize();
        let _ = lock_slice(&*boxed);
        Self(boxed)
    }

    /// Explicitly scrub the pinned buffer in place before unlocking its OS page (returns `true` if zeroed).
    pub fn zeroize_in_place(&mut self) -> bool {
        self.0.as_mut().zeroize();
        let cleared = self.0.iter().all(|&b| b == 0);
        let _ = unlock_slice(&*self.0);
        cleared
    }
}

impl Deref for PinnedSecret32 {
    type Target = [u8; 32];

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl Clone for PinnedSecret32 {
    fn clone(&self) -> Self {
        Self::new(*self.0)
    }
}

impl Drop for PinnedSecret32 {
    fn drop(&mut self) {
        self.0.as_mut().zeroize();
        let _ = unlock_slice(&*self.0);
    }
}

/// Unlocked in-memory Two-Tier Vault Keyring (`Zeroizing` + heap-pinned `VaultDEK`).
pub struct UnlockedVaultKeys {
    pub vault_dek: PinnedSecret32,
    pub kem_keypair: HybridKemKeypair,
    pub signing_keypair: HybridSigningKeypair,
}

impl UnlockedVaultKeys {
    /// Clone this keyring safely via `Zeroizing` key material so async operations can drop `AppState` locks.
    pub fn clone_keys(&self) -> Result<Self> {
        let kem_bytes = self.kem_keypair.to_secret_bytes()?;
        let sig_bytes = self.signing_keypair.to_secret_bytes();
        Ok(Self {
            vault_dek: self.vault_dek.clone(),
            kem_keypair: HybridKemKeypair::from_secret_bytes(&kem_bytes)?,
            signing_keypair: HybridSigningKeypair::from_secret_bytes(&sig_bytes)?,
        })
    }

    /// Generate a brand-new Two-Tier Vault Keyring and seal it under `master_password` + `pepper`.
    pub fn generate_new(
        master_password: &str,
        pepper: &[u8],
    ) -> Result<(Self, SealedVaultKeyring)> {
        Self::generate_new_with_kdf(master_password, pepper, Argon2ParamsConfig::new_random()?)
    }

    /// Generate a brand-new keyring using mobile-tuned `Argon2id` defaults (`32 MiB, t=5, p=2`).
    pub fn generate_new_mobile(
        master_password: &str,
        pepper: &[u8],
    ) -> Result<(Self, SealedVaultKeyring)> {
        Self::generate_new_with_kdf(
            master_password,
            pepper,
            Argon2ParamsConfig::new_mobile_random()?,
        )
    }

    /// Generate a brand-new keyring using explicit validated `Argon2ParamsConfig`.
    pub fn generate_new_with_kdf(
        master_password: &str,
        pepper: &[u8],
        kdf_params: Argon2ParamsConfig,
    ) -> Result<(Self, SealedVaultKeyring)> {
        validate_argon2_bounds(kdf_params.m_cost_kib, kdf_params.t_cost, kdf_params.p_cost)?;
        let salt = kdf_params.decoded_salt()?;
        let kek = derive_master_kek(
            master_password,
            &salt,
            pepper,
            kdf_params.m_cost_kib,
            kdf_params.t_cost,
            kdf_params.p_cost,
        )?;

        let raw_dek = Zeroizing::new(random_bytes::<32>()?);
        let vault_dek = PinnedSecret32::new(*raw_dek);
        let kem_keypair = HybridKemKeypair::generate();
        let signing_keypair = HybridSigningKeypair::generate();

        let unlocked = Self {
            vault_dek,
            kem_keypair,
            signing_keypair,
        };
        let sealed = unlocked.seal_with_kek(&kek, &kdf_params)?;
        Ok((unlocked, sealed))
    }

    /// Seal `VaultDEK` and PQ secret keys under an existing `Master KEK` (used on creation & master-password rotation).
    pub fn seal_with_kek(
        &self,
        kek: &[u8; 32],
        kdf_params: &Argon2ParamsConfig,
    ) -> Result<SealedVaultKeyring> {
        self.seal_with_kek_epochs(kek, kdf_params, 1, 1)
    }

    /// Seal `VaultDEK` and PQ secret keys with explicit split epochs (`pwd_wrap_epoch`, `dek_epoch`).
    pub fn seal_with_kek_epochs(
        &self,
        kek: &[u8; 32],
        kdf_params: &Argon2ParamsConfig,
        pwd_wrap_epoch: u64,
        dek_epoch: u64,
    ) -> Result<SealedVaultKeyring> {
        let wrapped_dek_kek = xchacha_encrypt(kek, &*self.vault_dek, b"apm/v3/wrap-dek")?;
        let kem_sk_bytes = self.kem_keypair.to_secret_bytes()?;
        let wrapped_pq_sk = xchacha_encrypt(kek, &kem_sk_bytes, b"apm/v3/wrap-kem-sk")?;
        let sig_sk_bytes = self.signing_keypair.to_secret_bytes();
        let wrapped_sig_sk = xchacha_encrypt(kek, &sig_sk_bytes, b"apm/v3/wrap-sig-sk")?;

        let wrapped_dek_pq = seal_pq_envelope(
            &*self.vault_dek,
            b"apm/v3/pq-recovery-dek",
            self.kem_keypair.public_key(),
            &self.signing_keypair,
        )?;

        let kdf_params_json = serde_json::to_string(kdf_params)
            .map_err(|e| CryptoError::InvalidFormat(e.to_string()))?;

        Ok(SealedVaultKeyring {
            kdf_algorithm: "argon2id-pepper-v1".into(),
            kdf_params_json,
            wrapped_dek_kek,
            mlkem1024_pk: self.kem_keypair.public_key().mlkem1024_pk.clone(),
            x25519_pk: self.kem_keypair.public_key().x25519_pk.to_vec(),
            wrapped_pq_sk,
            mldsa65_vk: self.signing_keypair.verifying_key().mldsa65_vk.clone(),
            ed25519_vk: self.signing_keypair.verifying_key().ed25519_vk.to_vec(),
            wrapped_sig_sk,
            wrapped_dek_pq,
            pwd_wrap_epoch: pwd_wrap_epoch.max(1),
            dek_epoch: dek_epoch.max(1),
        })
    }

    /// Unwrap `SealedVaultKeyring` using `master_password` + `pepper`.
    pub fn unseal_with_password(
        master_password: &str,
        pepper: &[u8],
        sealed: &SealedVaultKeyring,
    ) -> Result<Self> {
        if sealed.kdf_algorithm != "argon2id-pepper-v1" {
            return Err(CryptoError::InvalidFormat(format!(
                "unsupported vault kdf algorithm: {}",
                sealed.kdf_algorithm
            )));
        }
        let kdf_params: Argon2ParamsConfig = serde_json::from_str(&sealed.kdf_params_json)
            .map_err(|e| CryptoError::InvalidFormat(format!("invalid kdf params json: {e}")))?;
        validate_argon2_bounds(kdf_params.m_cost_kib, kdf_params.t_cost, kdf_params.p_cost)?;
        let salt = kdf_params.decoded_salt()?;
        let kek = derive_master_kek(
            master_password,
            &salt,
            pepper,
            kdf_params.m_cost_kib,
            kdf_params.t_cost,
            kdf_params.p_cost,
        )?;

        let dek_vec = xchacha_decrypt(&kek, &sealed.wrapped_dek_kek, b"apm/v3/wrap-dek")?;
        let kem_sk_vec = xchacha_decrypt(&kek, &sealed.wrapped_pq_sk, b"apm/v3/wrap-kem-sk")?;
        let sig_sk_vec = xchacha_decrypt(&kek, &sealed.wrapped_sig_sk, b"apm/v3/wrap-sig-sk")?;
        Self::verify_and_assemble(&dek_vec, &kem_sk_vec, &sig_sk_vec, sealed)
    }

    /// Seal `VaultDEK`, KEM secret key, and Signing secret key under a derived hardware slot KEK.
    pub fn seal_secrets_for_hardware(
        &self,
        hw_kek: &[u8; 32],
        slot_id: &str,
    ) -> Result<(Vec<u8>, Vec<u8>, Vec<u8>)> {
        let slot_key = hkdf_sha3_256(hw_kek, Some(slot_id.as_bytes()), CTX_HARDWARE_UNLOCK)?;
        let aad_dek = format!("hw:{slot_id}:dek");
        let aad_kem = format!("hw:{slot_id}:kem");
        let aad_sig = format!("hw:{slot_id}:sig");

        let wrapped_dek = xchacha_encrypt(&slot_key, &*self.vault_dek, aad_dek.as_bytes())?;
        let kem_sk_bytes = self.kem_keypair.to_secret_bytes()?;
        let wrapped_pq_sk = xchacha_encrypt(&slot_key, &kem_sk_bytes, aad_kem.as_bytes())?;
        let sig_sk_bytes = self.signing_keypair.to_secret_bytes();
        let wrapped_sig_sk = xchacha_encrypt(&slot_key, &sig_sk_bytes, aad_sig.as_bytes())?;
        Ok((wrapped_dek, wrapped_pq_sk, wrapped_sig_sk))
    }

    /// Unwrap full `UnlockedVaultKeys` from a hardware unlock slot and verify public key & PQ recovery consistency.
    pub fn unseal_from_hardware(
        hw_kek: &[u8; 32],
        slot_id: &str,
        sealed: &SealedVaultKeyring,
        wrapped_dek: &[u8],
        wrapped_pq_sk: &[u8],
        wrapped_sig_sk: &[u8],
    ) -> Result<Self> {
        let slot_key = hkdf_sha3_256(hw_kek, Some(slot_id.as_bytes()), CTX_HARDWARE_UNLOCK)?;
        let aad_dek = format!("hw:{slot_id}:dek");
        let aad_kem = format!("hw:{slot_id}:kem");
        let aad_sig = format!("hw:{slot_id}:sig");

        let dek_vec = xchacha_decrypt(&slot_key, wrapped_dek, aad_dek.as_bytes())?;
        let kem_sk_vec = xchacha_decrypt(&slot_key, wrapped_pq_sk, aad_kem.as_bytes())?;
        let sig_sk_vec = xchacha_decrypt(&slot_key, wrapped_sig_sk, aad_sig.as_bytes())?;
        Self::verify_and_assemble(&dek_vec, &kem_sk_vec, &sig_sk_vec, sealed)
    }

    /// Seal `UnlockedVaultKeys` under a Shamir recovery secret (`Doc 24`, independent of `pepper.key`).
    pub fn seal_secrets_for_recovery(
        &self,
        recovery_secret: &[u8; 32],
        set_id: &[u8; 8],
    ) -> Result<(Vec<u8>, Vec<u8>, Vec<u8>)> {
        let rec_key = hkdf_sha3_256(recovery_secret, Some(set_id), b"nullkey/recovery_slot/v1")?;
        let set_hex = hex::encode(set_id);
        let aad_dek = format!("recovery:{set_hex}:dek:v1");
        let aad_kem = format!("recovery:{set_hex}:kem:v1");
        let aad_sig = format!("recovery:{set_hex}:sig:v1");

        let wrapped_dek = xchacha_encrypt(&rec_key, &*self.vault_dek, aad_dek.as_bytes())?;
        let kem_sk_bytes = self.kem_keypair.to_secret_bytes()?;
        let wrapped_pq_sk = xchacha_encrypt(&rec_key, &kem_sk_bytes, aad_kem.as_bytes())?;
        let sig_sk_bytes = self.signing_keypair.to_secret_bytes();
        let wrapped_sig_sk = xchacha_encrypt(&rec_key, &sig_sk_bytes, aad_sig.as_bytes())?;
        Ok((wrapped_dek, wrapped_pq_sk, wrapped_sig_sk))
    }

    /// Unwrap full `UnlockedVaultKeys` from a revocable Shamir recovery slot (`Doc 24`).
    pub fn unseal_from_recovery(
        recovery_secret: &[u8; 32],
        set_id: &[u8; 8],
        sealed: &SealedVaultKeyring,
        wrapped_dek: &[u8],
        wrapped_pq_sk: &[u8],
        wrapped_sig_sk: &[u8],
    ) -> Result<Self> {
        let rec_key = hkdf_sha3_256(recovery_secret, Some(set_id), b"nullkey/recovery_slot/v1")?;
        let set_hex = hex::encode(set_id);
        let aad_dek = format!("recovery:{set_hex}:dek:v1");
        let aad_kem = format!("recovery:{set_hex}:kem:v1");
        let aad_sig = format!("recovery:{set_hex}:sig:v1");

        let dek_vec = xchacha_decrypt(&rec_key, wrapped_dek, aad_dek.as_bytes())?;
        let kem_sk_vec = xchacha_decrypt(&rec_key, wrapped_pq_sk, aad_kem.as_bytes())?;
        let sig_sk_vec = xchacha_decrypt(&rec_key, wrapped_sig_sk, aad_sig.as_bytes())?;
        Self::verify_and_assemble(&dek_vec, &kem_sk_vec, &sig_sk_vec, sealed)
    }

    fn verify_and_assemble(
        dek_vec: &[u8],
        kem_sk_vec: &[u8],
        sig_sk_vec: &[u8],
        sealed: &SealedVaultKeyring,
    ) -> Result<Self> {
        let dek_arr = Zeroizing::new(
            <[u8; 32]>::try_from(dek_vec)
                .map_err(|_| CryptoError::InvalidKey("unwrapped dek length invalid".into()))?,
        );
        let vault_dek = PinnedSecret32::new(*dek_arr);

        let kem_keypair = HybridKemKeypair::from_secret_bytes(kem_sk_vec)?;
        let signing_keypair = HybridSigningKeypair::from_secret_bytes(sig_sk_vec)?;

        let ed_vk: [u8; 32] = sealed
            .ed25519_vk
            .as_slice()
            .try_into()
            .map_err(|_| CryptoError::InvalidKey("invalid ed25519_vk length".into()))?;
        let x_pk: [u8; 32] = sealed
            .x25519_pk
            .as_slice()
            .try_into()
            .map_err(|_| CryptoError::InvalidKey("invalid x25519_pk length".into()))?;
        let expected_pk = HybridKemPublicKey {
            mlkem1024_pk: sealed.mlkem1024_pk.clone(),
            x25519_pk: x_pk,
        };
        let expected_vk = HybridVerifyingKey {
            mldsa65_vk: sealed.mldsa65_vk.clone(),
            ed25519_vk: ed_vk,
        };
        if kem_keypair.public_key() != &expected_pk
            || signing_keypair.verifying_key() != &expected_vk
        {
            return Err(CryptoError::InvalidKey(
                "unwrapped PQ keypair does not match stored public keys".into(),
            ));
        }

        let pq_dek = open_pq_envelope(
            &sealed.wrapped_dek_pq,
            b"apm/v3/pq-recovery-dek",
            &kem_keypair,
            &expected_vk,
        )?;
        if !crate::memlock::constant_time_eq(pq_dek.as_slice(), vault_dek.as_slice()) {
            return Err(CryptoError::InvalidKey("pq recovery dek mismatch".into()));
        }

        Ok(Self {
            vault_dek,
            kem_keypair,
            signing_keypair,
        })
    }

    /// Short hex fingerprint of the vault's Hybrid PQ identity keys for UI display.
    pub fn pq_fingerprint(&self) -> String {
        let mut hasher = blake3::Hasher::new();
        hasher.update(&self.kem_keypair.public_key().mlkem1024_pk);
        hasher.update(&self.kem_keypair.public_key().x25519_pk);
        hasher.update(&self.signing_keypair.verifying_key().mldsa65_vk);
        hasher.update(&self.signing_keypair.verifying_key().ed25519_vk);
        let hex = hasher.finalize().to_hex();
        format!("PQ-{}", hex[..16].to_uppercase())
    }

    /// Canonical length-prefixed `SHA3-256` fingerprint of the vault's dual signing keys (`nk-lan-p2p v2`).
    pub fn signing_fingerprint_v2(&self) -> String {
        crate::pqc::signing_fingerprint_v2(
            &self.signing_keypair.verifying_key().mldsa65_vk,
            &self.signing_keypair.verifying_key().ed25519_vk,
        )
    }
}
