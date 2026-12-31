use ed25519_dalek::{
    Signature as EdSignature, Signer as EdSigner, SigningKey as EdSigningKey,
    Verifier as EdVerifier, VerifyingKey as EdVerifyingKey,
};
use ml_dsa::{
    B32 as MlDsaSeed, EncodedSignature, EncodedVerifyingKey, Keypair, MlDsa65,
    Signature as MlDsaSignature, SigningKey as MlDsaSigningKey, VerifyingKey as MlDsaVerifyingKey,
};
use ml_kem::kem::{Ciphertext, Decapsulate, Encapsulate, Key, KeyExport};
use ml_kem::{DecapsulationKey, EncapsulationKey, MlKem768, MlKem1024, Seed as MlKemSeed};
use x25519_dalek::{EphemeralSecret, PublicKey as X25519PublicKey, StaticSecret as X25519Static};
use zeroize::{Zeroize, Zeroizing};

use crate::error::{CryptoError, Result};
use crate::kdf::{hkdf_sha3_256, sha3_256_digest};
use crate::memlock::os_rng;

pub const MLKEM1024_PK_LEN: usize = 1568;
pub const MLKEM1024_CT_LEN: usize = 1568;
pub const MLKEM1024_SEED_LEN: usize = 64;
pub const X25519_KEY_LEN: usize = 32;

pub const MLDSA65_VK_LEN: usize = 1952;
pub const MLDSA65_SIG_LEN: usize = 3309;
pub const MLDSA65_SEED_LEN: usize = 32;
pub const ED25519_KEY_LEN: usize = 32;
pub const ED25519_SIG_LEN: usize = 64;

const HYBRID_KEM_INFO: &[u8] = b"apm-hybrid-kem-v3";

/// Public encapsulation keypair: `ML-KEM-1024` + `X25519`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct HybridKemPublicKey {
    pub mlkem1024_pk: Vec<u8>,
    pub x25519_pk: [u8; X25519_KEY_LEN],
}

/// Hybrid KEM ciphertext: ephemeral `X25519` public key + `ML-KEM-1024` ciphertext.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct HybridKemCiphertext {
    pub eph_x25519_pk: [u8; X25519_KEY_LEN],
    pub mlkem1024_ct: Vec<u8>,
}

/// Secret decapsulation keypair stored encrypted under Master KEK (`96 bytes` total seeds/keys).
pub struct HybridKemKeypair {
    mlkem_dk: DecapsulationKey<MlKem1024>,
    x25519_sk: X25519Static,
    public: HybridKemPublicKey,
}

impl HybridKemKeypair {
    /// Generate a fresh `ML-KEM-1024 + X25519` keypair from the OS CSPRNG.
    pub fn generate() -> Self {
        use ml_kem::kem::Kem;
        let (mlkem_dk, mlkem_ek) = MlKem1024::generate_keypair();
        let x25519_sk = X25519Static::random();
        let x25519_pk = X25519PublicKey::from(&x25519_sk);
        let public = HybridKemPublicKey {
            mlkem1024_pk: mlkem_ek.to_bytes().as_slice().to_vec(),
            x25519_pk: x25519_pk.to_bytes(),
        };
        Self {
            mlkem_dk,
            x25519_sk,
            public,
        }
    }

    pub fn public_key(&self) -> &HybridKemPublicKey {
        &self.public
    }

    /// Serialize secret material as `mlkem_seed(64B) || x25519_sk(32B)`.
    pub fn to_secret_bytes(&self) -> Result<Zeroizing<Vec<u8>>> {
        let seed = Zeroizing::new(
            self.mlkem_dk
                .to_seed()
                .ok_or_else(|| CryptoError::InvalidKey("ml-kem key missing seed".into()))?,
        );
        let mut x_raw = self.x25519_sk.to_bytes();
        let mut out = Zeroizing::new(Vec::with_capacity(MLKEM1024_SEED_LEN + X25519_KEY_LEN));
        out.extend_from_slice(seed.as_slice());
        out.extend_from_slice(&x_raw);
        x_raw.zeroize();
        Ok(out)
    }

    /// Restore keypair from `mlkem_seed(64B) || x25519_sk(32B)`.
    pub fn from_secret_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != MLKEM1024_SEED_LEN + X25519_KEY_LEN {
            return Err(CryptoError::InvalidKey(format!(
                "expected {} hybrid KEM secret bytes, got {}",
                MLKEM1024_SEED_LEN + X25519_KEY_LEN,
                bytes.len()
            )));
        }
        let mut seed_arr = [0u8; MLKEM1024_SEED_LEN];
        seed_arr.copy_from_slice(&bytes[..MLKEM1024_SEED_LEN]);
        let seed = MlKemSeed::from(seed_arr);
        seed_arr.zeroize();
        let mlkem_dk = DecapsulationKey::<MlKem1024>::from_seed(seed);

        let mut x_arr = [0u8; X25519_KEY_LEN];
        x_arr.copy_from_slice(&bytes[MLKEM1024_SEED_LEN..]);
        let x25519_sk = X25519Static::from(x_arr);
        x_arr.zeroize();

        let x25519_pk = X25519PublicKey::from(&x25519_sk);
        let public = HybridKemPublicKey {
            mlkem1024_pk: mlkem_dk.encapsulation_key().to_bytes().as_slice().to_vec(),
            x25519_pk: x25519_pk.to_bytes(),
        };
        Ok(Self {
            mlkem_dk,
            x25519_sk,
            public,
        })
    }

    /// Decapsulate hybrid ciphertext and combine `SS_pq || SS_cl || mlkem_ct || eph_pk` via `HKDF-SHA3-256`.
    pub fn decapsulate(&self, ct: &HybridKemCiphertext) -> Result<Zeroizing<[u8; 32]>> {
        if ct.mlkem1024_ct.len() != MLKEM1024_CT_LEN {
            return Err(CryptoError::InvalidFormat(format!(
                "expected {} byte ML-KEM-1024 ciphertext, got {}",
                MLKEM1024_CT_LEN,
                ct.mlkem1024_ct.len()
            )));
        }
        let ct_arr = Ciphertext::<MlKem1024>::try_from(ct.mlkem1024_ct.as_slice())
            .map_err(|_| CryptoError::InvalidFormat("invalid ml-kem ciphertext".into()))?;
        let ss_pq = self.mlkem_dk.decapsulate(&ct_arr);

        let eph_pk = X25519PublicKey::from(ct.eph_x25519_pk);
        let ss_cl = self.x25519_sk.diffie_hellman(&eph_pk);
        if !ss_cl.was_contributory() {
            return Err(CryptoError::InvalidKey(
                "non-contributory X25519 ephemeral key".into(),
            ));
        }

        combine_hybrid_shared_secret(
            ss_pq.as_slice(),
            ss_cl.as_bytes(),
            &ct.mlkem1024_ct,
            &ct.eph_x25519_pk,
        )
    }
}

impl HybridKemPublicKey {
    /// Encapsulate a fresh 32-byte hybrid shared secret to this public key.
    pub fn encapsulate(&self) -> Result<(HybridKemCiphertext, Zeroizing<[u8; 32]>)> {
        if self.mlkem1024_pk.len() != MLKEM1024_PK_LEN {
            return Err(CryptoError::InvalidKey(format!(
                "expected {} byte ML-KEM-1024 public key, got {}",
                MLKEM1024_PK_LEN,
                self.mlkem1024_pk.len()
            )));
        }
        let ek_arr = Key::<EncapsulationKey<MlKem1024>>::try_from(self.mlkem1024_pk.as_slice())
            .map_err(|_| CryptoError::InvalidKey("invalid ml-kem public key".into()))?;
        let ek = EncapsulationKey::<MlKem1024>::new(&ek_arr).map_err(|_| {
            CryptoError::InvalidKey("ml-kem encapsulation key validation failed".into())
        })?;

        let (mlkem_ct, ss_pq) = ek.encapsulate();

        let eph_sk = EphemeralSecret::random();
        let eph_pk = X25519PublicKey::from(&eph_sk);
        let peer_pk = X25519PublicKey::from(self.x25519_pk);
        let ss_cl = eph_sk.diffie_hellman(&peer_pk);
        if !ss_cl.was_contributory() {
            return Err(CryptoError::InvalidKey(
                "non-contributory X25519 peer public key".into(),
            ));
        }

        let mlkem_ct_vec = mlkem_ct.as_slice().to_vec();
        let eph_pk_bytes = eph_pk.to_bytes();
        let ss = combine_hybrid_shared_secret(
            ss_pq.as_slice(),
            ss_cl.as_bytes(),
            &mlkem_ct_vec,
            &eph_pk_bytes,
        )?;

        Ok((
            HybridKemCiphertext {
                eph_x25519_pk: eph_pk_bytes,
                mlkem1024_ct: mlkem_ct_vec,
            },
            ss,
        ))
    }
}

fn combine_hybrid_shared_secret(
    ss_pq: &[u8],
    ss_cl: &[u8],
    mlkem_ct: &[u8],
    eph_pk: &[u8],
) -> Result<Zeroizing<[u8; 32]>> {
    let mut ikm = Zeroizing::new(Vec::with_capacity(
        ss_pq.len() + ss_cl.len() + mlkem_ct.len() + eph_pk.len(),
    ));
    ikm.extend_from_slice(ss_pq);
    ikm.extend_from_slice(ss_cl);
    ikm.extend_from_slice(mlkem_ct);
    ikm.extend_from_slice(eph_pk);
    hkdf_sha3_256(&ikm, None, HYBRID_KEM_INFO)
}

/// Public verification keypair: `ML-DSA-65` + `Ed25519`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct HybridVerifyingKey {
    pub mldsa65_vk: Vec<u8>,
    pub ed25519_vk: [u8; ED25519_KEY_LEN],
}

/// Dual signature: `ML-DSA-65` + `Ed25519` (both must verify).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct HybridSignature {
    pub mldsa65_sig: Vec<u8>,
    pub ed25519_sig: Vec<u8>,
}

/// Secret signing keypair stored encrypted under Master KEK (`64 bytes` total seeds).
pub struct HybridSigningKeypair {
    mldsa_sk: MlDsaSigningKey<MlDsa65>,
    ed_sk: EdSigningKey,
    verifying: HybridVerifyingKey,
}

impl HybridSigningKeypair {
    /// Generate a fresh `ML-DSA-65 + Ed25519` signing keypair.
    pub fn generate() -> Self {
        use ml_dsa::Generate;
        let mldsa_sk = MlDsaSigningKey::<MlDsa65>::generate();
        let mut rng = os_rng();
        let ed_sk = EdSigningKey::generate(&mut rng);

        let verifying = HybridVerifyingKey {
            mldsa65_vk: mldsa_sk.verifying_key().encode().as_slice().to_vec(),
            ed25519_vk: ed_sk.verifying_key().to_bytes(),
        };
        Self {
            mldsa_sk,
            ed_sk,
            verifying,
        }
    }

    pub fn verifying_key(&self) -> &HybridVerifyingKey {
        &self.verifying
    }

    /// Serialize secret seeds as `mldsa_seed(32B) || ed25519_seed(32B)`.
    pub fn to_secret_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::with_capacity(MLDSA65_SEED_LEN + ED25519_KEY_LEN));
        out.extend_from_slice(self.mldsa_sk.as_seed().as_slice());
        let mut ed_raw = self.ed_sk.to_bytes();
        out.extend_from_slice(&ed_raw);
        ed_raw.zeroize();
        out
    }

    /// Restore signing keypair from `mldsa_seed(32B) || ed25519_seed(32B)`.
    pub fn from_secret_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != MLDSA65_SEED_LEN + ED25519_KEY_LEN {
            return Err(CryptoError::InvalidKey(format!(
                "expected {} hybrid signing secret bytes, got {}",
                MLDSA65_SEED_LEN + ED25519_KEY_LEN,
                bytes.len()
            )));
        }
        let mut mldsa_seed_arr = [0u8; MLDSA65_SEED_LEN];
        mldsa_seed_arr.copy_from_slice(&bytes[..MLDSA65_SEED_LEN]);
        let mldsa_seed = MlDsaSeed::from(mldsa_seed_arr);
        mldsa_seed_arr.zeroize();
        let mldsa_sk = MlDsaSigningKey::<MlDsa65>::from_seed(&mldsa_seed);

        let mut ed_seed = [0u8; ED25519_KEY_LEN];
        ed_seed.copy_from_slice(&bytes[MLDSA65_SEED_LEN..]);
        let ed_sk = EdSigningKey::from_bytes(&ed_seed);
        ed_seed.zeroize();

        let verifying = HybridVerifyingKey {
            mldsa65_vk: mldsa_sk.verifying_key().encode().as_slice().to_vec(),
            ed25519_vk: ed_sk.verifying_key().to_bytes(),
        };
        Ok(Self {
            mldsa_sk,
            ed_sk,
            verifying,
        })
    }

    /// Produce dual signatures (`ML-DSA-65` + `Ed25519`) over `msg`.
    pub fn sign(&self, msg: &[u8]) -> Result<HybridSignature> {
        let pq_sig = self
            .mldsa_sk
            .try_sign(msg)
            .map_err(|e| CryptoError::Encryption(format!("ml-dsa signing failed: {e}")))?;
        let ed_sig = self.ed_sk.sign(msg);
        Ok(HybridSignature {
            mldsa65_sig: pq_sig.encode().as_slice().to_vec(),
            ed25519_sig: ed_sig.to_bytes().to_vec(),
        })
    }
}

impl HybridVerifyingKey {
    /// Verify BOTH `ML-DSA-65` and `Ed25519` signatures; fail if either fails.
    pub fn verify(&self, msg: &[u8], sig: &HybridSignature) -> Result<()> {
        if self.mldsa65_vk.len() != MLDSA65_VK_LEN {
            return Err(CryptoError::InvalidKey(
                "invalid ml-dsa verifying key length".into(),
            ));
        }
        if sig.mldsa65_sig.len() != MLDSA65_SIG_LEN || sig.ed25519_sig.len() != ED25519_SIG_LEN {
            return Err(CryptoError::InvalidSignature);
        }

        let vk_enc = EncodedVerifyingKey::<MlDsa65>::try_from(self.mldsa65_vk.as_slice())
            .map_err(|_| CryptoError::InvalidKey("malformed ml-dsa verifying key".into()))?;
        let mldsa_vk = MlDsaVerifyingKey::<MlDsa65>::decode(&vk_enc);

        let sig_enc = EncodedSignature::<MlDsa65>::try_from(sig.mldsa65_sig.as_slice())
            .map_err(|_| CryptoError::InvalidSignature)?;
        let mldsa_sig =
            MlDsaSignature::<MlDsa65>::decode(&sig_enc).ok_or(CryptoError::InvalidSignature)?;

        mldsa_vk
            .verify(msg, &mldsa_sig)
            .map_err(|_| CryptoError::InvalidSignature)?;

        let ed_vk = EdVerifyingKey::from_bytes(&self.ed25519_vk)
            .map_err(|_| CryptoError::InvalidKey("malformed ed25519 verifying key".into()))?;
        let ed_sig_arr: [u8; ED25519_SIG_LEN] = sig
            .ed25519_sig
            .as_slice()
            .try_into()
            .map_err(|_| CryptoError::InvalidSignature)?;
        let ed_sig = EdSignature::from_bytes(&ed_sig_arr);
        ed_vk
            .verify(msg, &ed_sig)
            .map_err(|_| CryptoError::InvalidSignature)?;

        Ok(())
    }
}

// ==================== IETF X25519MLKEM768 (TLS 1.3 0x11EC) ====================

pub const MLKEM768_EK_LEN: usize = 1184;
pub const MLKEM768_CT_LEN: usize = 1088;
pub const X25519MLKEM768_CLIENT_SHARE_LEN: usize = MLKEM768_EK_LEN + X25519_KEY_LEN;
pub const X25519MLKEM768_SERVER_SHARE_LEN: usize = MLKEM768_CT_LEN + X25519_KEY_LEN;

/// Client ephemeral state for a single TLS 1.3 `X25519MLKEM768` key exchange.
pub struct TlsX25519MlKem768ClientState {
    mlkem_dk: DecapsulationKey<MlKem768>,
    x25519_sk: EphemeralSecret,
    pub client_share: Vec<u8>,
}

/// Start client side of `X25519MLKEM768` (`mlkem768_ek(1184B) || x25519_pk(32B)`).
pub fn tls_x25519mlkem768_client_start() -> TlsX25519MlKem768ClientState {
    use ml_kem::kem::Kem;
    let (mlkem_dk, mlkem_ek) = MlKem768::generate_keypair();
    let x25519_sk = EphemeralSecret::random();
    let x25519_pk = X25519PublicKey::from(&x25519_sk);

    let mut share = Vec::with_capacity(X25519MLKEM768_CLIENT_SHARE_LEN);
    share.extend_from_slice(mlkem_ek.to_bytes().as_slice());
    share.extend_from_slice(x25519_pk.as_bytes());
    TlsX25519MlKem768ClientState {
        mlkem_dk,
        x25519_sk,
        client_share: share,
    }
}

/// Complete client side of `X25519MLKEM768` from server's `mlkem768_ct(1088B) || x25519_pk(32B)`.
pub fn tls_x25519mlkem768_client_finish(
    state: TlsX25519MlKem768ClientState,
    server_share: &[u8],
) -> Result<Zeroizing<[u8; 64]>> {
    if server_share.len() != X25519MLKEM768_SERVER_SHARE_LEN {
        return Err(CryptoError::InvalidFormat(format!(
            "expected {} byte X25519MLKEM768 server share, got {}",
            X25519MLKEM768_SERVER_SHARE_LEN,
            server_share.len()
        )));
    }
    let ct_arr = Ciphertext::<MlKem768>::try_from(&server_share[..MLKEM768_CT_LEN])
        .map_err(|_| CryptoError::InvalidFormat("invalid ML-KEM-768 ciphertext".into()))?;
    let ss_pq = state.mlkem_dk.decapsulate(&ct_arr);

    let x_pk_arr: [u8; 32] = server_share[MLKEM768_CT_LEN..]
        .try_into()
        .map_err(|_| CryptoError::InvalidFormat("invalid server X25519 share".into()))?;
    let ss_cl = state
        .x25519_sk
        .diffie_hellman(&X25519PublicKey::from(x_pk_arr));
    if !ss_cl.was_contributory() {
        return Err(CryptoError::InvalidKey(
            "non-contributory X25519 peer share".into(),
        ));
    }

    let mut out = Zeroizing::new([0u8; 64]);
    out[..32].copy_from_slice(ss_pq.as_slice());
    out[32..].copy_from_slice(ss_cl.as_bytes());
    Ok(out)
}

/// Complete server side of `X25519MLKEM768` returning `(server_share, 64B_shared_secret)`.
pub fn tls_x25519mlkem768_server_accept(
    client_share: &[u8],
) -> Result<(Vec<u8>, Zeroizing<[u8; 64]>)> {
    if client_share.len() != X25519MLKEM768_CLIENT_SHARE_LEN {
        return Err(CryptoError::InvalidFormat(format!(
            "expected {} byte X25519MLKEM768 client share, got {}",
            X25519MLKEM768_CLIENT_SHARE_LEN,
            client_share.len()
        )));
    }
    let ek_arr = Key::<EncapsulationKey<MlKem768>>::try_from(&client_share[..MLKEM768_EK_LEN])
        .map_err(|_| CryptoError::InvalidKey("invalid ML-KEM-768 client key".into()))?;
    let ek = EncapsulationKey::<MlKem768>::new(&ek_arr)
        .map_err(|_| CryptoError::InvalidKey("ML-KEM-768 encapsulation check failed".into()))?;
    let (ct_pq, ss_pq) = ek.encapsulate();

    let eph_sk = EphemeralSecret::random();
    let eph_pk = X25519PublicKey::from(&eph_sk);
    let peer_pk_arr: [u8; 32] = client_share[MLKEM768_EK_LEN..]
        .try_into()
        .map_err(|_| CryptoError::InvalidFormat("invalid client X25519 share".into()))?;
    let ss_cl = eph_sk.diffie_hellman(&X25519PublicKey::from(peer_pk_arr));
    if !ss_cl.was_contributory() {
        return Err(CryptoError::InvalidKey(
            "non-contributory X25519 client share".into(),
        ));
    }

    let mut server_share = Vec::with_capacity(X25519MLKEM768_SERVER_SHARE_LEN);
    server_share.extend_from_slice(ct_pq.as_slice());
    server_share.extend_from_slice(eph_pk.as_bytes());

    let mut secret = Zeroizing::new([0u8; 64]);
    secret[..32].copy_from_slice(ss_pq.as_slice());
    secret[32..].copy_from_slice(ss_cl.as_bytes());
    Ok((server_share, secret))
}

// ==================== Ephemeral LAN P2P Hybrid KEM & Canonical Fingerprint (`v2`) ====================

/// Write a length-prefixed slice (`u32_be(len) || data`) to avoid delimiter ambiguity.
pub fn push_length_prefixed(buf: &mut Vec<u8>, data: &[u8]) {
    buf.extend_from_slice(&(data.len() as u32).to_be_bytes());
    buf.extend_from_slice(data);
}

/// Canonical length-prefixed `SHA3-256` fingerprint of the vault's dual signing public keys.
///
/// Format: lowercase hex of `SHA3-256(LP(mldsa65_vk) || LP(ed25519_vk))`.
pub fn signing_fingerprint_v2(mldsa65_vk: &[u8], ed25519_vk: &[u8]) -> String {
    let mut buf = Vec::with_capacity(8 + mldsa65_vk.len() + ed25519_vk.len());
    push_length_prefixed(&mut buf, mldsa65_vk);
    push_length_prefixed(&mut buf, ed25519_vk);
    hex::encode(sha3_256_digest(&buf))
}

/// Per-session ephemeral server state for `nk-lan-p2p v2` (`ML-KEM-1024 + X25519` forward secrecy).
pub struct EphemeralHybridKemServerState {
    mlkem_dk: DecapsulationKey<MlKem1024>,
    x25519_sk: EphemeralSecret,
    pub mlkem1024_ek: Vec<u8>,
    pub x25519_pk: [u8; X25519_KEY_LEN],
}

/// Generate fresh ephemeral `ML-KEM-1024 + X25519` server keys (never reuse static vault keys!).
pub fn ephemeral_hybrid_kem_generate() -> EphemeralHybridKemServerState {
    use ml_kem::kem::Kem;
    let (mlkem_dk, mlkem_ek) = MlKem1024::generate_keypair();
    let x25519_sk = EphemeralSecret::random();
    let x25519_pk = X25519PublicKey::from(&x25519_sk).to_bytes();
    EphemeralHybridKemServerState {
        mlkem_dk,
        x25519_sk,
        mlkem1024_ek: mlkem_ek.to_bytes().as_slice().to_vec(),
        x25519_pk,
    }
}

/// Zeroized 32-byte shared secret material.
pub type HybridSecret32 = Zeroizing<[u8; 32]>;
/// Server-side ephemeral hybrid KEM output: `(ss_mlkem1024, ss_x25519)`.
pub type HybridKemSharedSecrets = (HybridSecret32, HybridSecret32);
/// Client-side ephemeral hybrid KEM output: `(mlkem1024_ct, ss_mlkem1024, ss_x25519)`.
pub type ClientHybridKemOutput = (Vec<u8>, HybridSecret32, HybridSecret32);

impl EphemeralHybridKemServerState {
    /// Decapsulate client `ML-KEM-1024` ciphertext and complete ephemeral `X25519` DH (`was_contributory()`).
    /// Returns `(ss_mlkem1024, ss_x25519)` in zeroized buffers.
    pub fn finish(
        self,
        mlkem1024_ct: &[u8],
        peer_eph_x25519_pk: &[u8; X25519_KEY_LEN],
    ) -> Result<HybridKemSharedSecrets> {
        if mlkem1024_ct.len() != MLKEM1024_CT_LEN {
            return Err(CryptoError::InvalidFormat(format!(
                "expected {} byte ML-KEM-1024 ciphertext, got {}",
                MLKEM1024_CT_LEN,
                mlkem1024_ct.len()
            )));
        }
        let ct_arr = Ciphertext::<MlKem1024>::try_from(mlkem1024_ct)
            .map_err(|_| CryptoError::InvalidFormat("invalid ml-kem ciphertext".into()))?;
        let ss_pq_raw = self.mlkem_dk.decapsulate(&ct_arr);
        let mut ss_pq = Zeroizing::new([0u8; 32]);
        ss_pq.copy_from_slice(ss_pq_raw.as_slice());

        let ss_cl_raw = self
            .x25519_sk
            .diffie_hellman(&X25519PublicKey::from(*peer_eph_x25519_pk));
        if !ss_cl_raw.was_contributory() {
            return Err(CryptoError::InvalidKey(
                "non-contributory client X25519 ephemeral key".into(),
            ));
        }
        let mut ss_cl = Zeroizing::new([0u8; 32]);
        ss_cl.copy_from_slice(ss_cl_raw.as_bytes());
        Ok((ss_pq, ss_cl))
    }
}

/// Per-session ephemeral client state for `nk-lan-p2p v2` (`ML-KEM-1024 + X25519` forward secrecy).
pub struct EphemeralHybridKemClientState {
    x25519_sk: EphemeralSecret,
    pub x25519_pk: [u8; X25519_KEY_LEN],
}

/// Generate a fresh ephemeral `X25519` client share for `nk-lan-p2p v2` `ClientHello`.
pub fn ephemeral_hybrid_kem_client_start() -> EphemeralHybridKemClientState {
    let x25519_sk = EphemeralSecret::random();
    let x25519_pk = X25519PublicKey::from(&x25519_sk).to_bytes();
    EphemeralHybridKemClientState {
        x25519_sk,
        x25519_pk,
    }
}

impl EphemeralHybridKemClientState {
    /// Complete client-side ephemeral `ML-KEM-1024 + X25519` encapsulation (`was_contributory()`).
    pub fn finish(
        self,
        server_mlkem1024_ek: &[u8],
        server_eph_x25519_pk: &[u8; X25519_KEY_LEN],
    ) -> Result<ClientHybridKemOutput> {
        ephemeral_hybrid_kem_client_finish(
            self.x25519_sk,
            server_mlkem1024_ek,
            server_eph_x25519_pk,
        )
    }
}

/// Client-side ephemeral encapsulation for `nk-lan-p2p v2`.
pub fn ephemeral_hybrid_kem_client_finish(
    client_x25519_sk: EphemeralSecret,
    server_mlkem1024_ek: &[u8],
    server_eph_x25519_pk: &[u8; X25519_KEY_LEN],
) -> Result<ClientHybridKemOutput> {
    if server_mlkem1024_ek.len() != MLKEM1024_PK_LEN {
        return Err(CryptoError::InvalidKey(format!(
            "expected {} byte ML-KEM-1024 public key, got {}",
            MLKEM1024_PK_LEN,
            server_mlkem1024_ek.len()
        )));
    }
    let ek_arr = Key::<EncapsulationKey<MlKem1024>>::try_from(server_mlkem1024_ek)
        .map_err(|_| CryptoError::InvalidKey("invalid ml-kem public key".into()))?;
    let ek = EncapsulationKey::<MlKem1024>::new(&ek_arr).map_err(|_| {
        CryptoError::InvalidKey("ml-kem encapsulation key validation failed".into())
    })?;
    let (mlkem_ct, ss_pq_raw) = ek.encapsulate();
    let mut ss_pq = Zeroizing::new([0u8; 32]);
    ss_pq.copy_from_slice(ss_pq_raw.as_slice());

    let ss_cl_raw = client_x25519_sk.diffie_hellman(&X25519PublicKey::from(*server_eph_x25519_pk));
    if !ss_cl_raw.was_contributory() {
        return Err(CryptoError::InvalidKey(
            "non-contributory server X25519 ephemeral key".into(),
        ));
    }
    let mut ss_cl = Zeroizing::new([0u8; 32]);
    ss_cl.copy_from_slice(ss_cl_raw.as_bytes());
    Ok((mlkem_ct.as_slice().to_vec(), ss_pq, ss_cl))
}

#[cfg(test)]
mod ephemeral_v2_tests {
    use super::*;

    #[test]
    fn ephemeral_hybrid_kem_roundtrip_and_non_contributory_reject() {
        let srv = ephemeral_hybrid_kem_generate();
        let cli_sk = EphemeralSecret::random();
        let cli_pk = X25519PublicKey::from(&cli_sk).to_bytes();

        let (ct, cli_pq, cli_cl) =
            ephemeral_hybrid_kem_client_finish(cli_sk, &srv.mlkem1024_ek, &srv.x25519_pk).unwrap();
        let (srv_pq, srv_cl) = srv.finish(&ct, &cli_pk).unwrap();
        assert_eq!(cli_pq.as_slice(), srv_pq.as_slice());
        assert_eq!(cli_cl.as_slice(), srv_cl.as_slice());

        // Zero X25519 public key must be rejected as non-contributory.
        let srv2 = ephemeral_hybrid_kem_generate();
        assert!(srv2.finish(&ct, &[0u8; 32]).is_err());
    }

    #[test]
    fn signing_fingerprint_v2_is_length_prefixed_sha3_hex() {
        let kp = HybridSigningKeypair::generate();
        let fp = signing_fingerprint_v2(
            &kp.verifying_key().mldsa65_vk,
            &kp.verifying_key().ed25519_vk,
        );
        assert_eq!(fp.len(), 64);
        assert_eq!(
            fp,
            signing_fingerprint_v2(
                &kp.verifying_key().mldsa65_vk,
                &kp.verifying_key().ed25519_vk
            )
        );
        // Delimiter ambiguity check: ([1,2],[3]) != ([1],[2,3]).
        assert_ne!(
            signing_fingerprint_v2(&[1, 2], &[3]),
            signing_fingerprint_v2(&[1], &[2, 3])
        );
    }
}
