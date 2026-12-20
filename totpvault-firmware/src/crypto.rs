use aes_gcm::aead::{Aead, KeyInit, OsRng}; // Traits for key generation and random number generation
use aes_gcm::{Aes256Gcm, Error, Key, Nonce};
use base64::engine::general_purpose::STANDARD_NO_PAD;
use base64::{Engine, prelude::BASE64_STANDARD};
use ed25519_dalek::{SECRET_KEY_LENGTH, Signature, Signer, SigningKey};
use libcrux_ml_dsa::{ml_dsa_44, ml_dsa_87};
use p384::ecdsa;
use rand::{Rng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};
use totpvault_lib::{NONCE_CHALLENGE_LEN, NVS_KEY_ED25519, RawSSHSignature, SALT_LEN};
use zeroize::{Zeroize, Zeroizing};

use crate::{ssh_keys::SSHKeypair, storage};

pub const AES_IV_LEN: usize = 12;
pub const AES_KEY_LEN: usize = 256 / 8;
const P384_SCALAR_LEN: usize = <p384::elliptic_curve::FieldBytesSize<p384::NistP384> as p384::elliptic_curve::array::typenum::Unsigned>::USIZE;

#[derive(Serialize, Deserialize)]
pub struct Ed25519Keypair {
    pub ed25519_seed: Zeroizing<[u8; SECRET_KEY_LENGTH]>,
}

impl SSHKeypair for Ed25519Keypair {
    fn public_key(&self) -> Result<Vec<u8>, String> {
        let signing_key = SigningKey::from_bytes(&self.ed25519_seed);
        let verifying_key = signing_key.verifying_key();

        Ok(verifying_key.as_bytes().to_vec())
    }

    fn public_key_hash(&self) -> Result<String, String> {
        Ok(ssh_public_key_hash(b"ssh-ed25519", &self.public_key()?))
    }

    fn sign(&self, message: &[u8]) -> Result<RawSSHSignature, String> {
        let signing_key = SigningKey::from_bytes(&self.ed25519_seed);
        let signature = signing_key.sign(message);
        Ok(RawSSHSignature::Ed25519 {
            signature: signature.to_vec(),
        })
    }
}

impl Ed25519Keypair {
    pub fn new() -> Self {
        let mut keypair = Ed25519Keypair {
            ed25519_seed: Zeroizing::new([0; SECRET_KEY_LENGTH]),
        };
        let mut rng = OsRng;
        rng.fill(keypair.ed25519_seed.as_mut());

        keypair
    }
}

#[derive(Serialize, Deserialize)]
pub struct MLDSA87p384Keypair {
    pub mldsa87_seed: Zeroizing<[u8; libcrux_ml_dsa::KEY_GENERATION_RANDOMNESS_SIZE]>,
    pub p384_scalar: Zeroizing<Vec<u8>>, // We have to use a Vec here because Serde only supports serializing arrays up to 32b
}

impl SSHKeypair for MLDSA87p384Keypair {
    // Raw composite public key (2693 bytes)
    // +----------------------+---------------------+-----------------------+
    // | ML-DSA-87 public key | P-384 point length   | Uncompressed SEC1     |
    // | 2592 bytes           | 4 bytes (big-endian) | P-384 point, 97 bytes  |
    // +----------------------+---------------------+-----------------------+
    fn public_key(&self) -> Result<Vec<u8>, String> {
        let p384_key = self.get_p384_keypair()?;
        let point = p384_key.verifying_key().to_sec1_point(false);
        let point_bytes = point.as_bytes();
        let mldsa_key = self.get_mldsa87_keypair();
        let mldsa_bytes = mldsa_key.verification_key.as_slice();

        let mut public_key = Vec::with_capacity(mldsa_bytes.len() + 4 + point_bytes.len());
        public_key.extend_from_slice(mldsa_bytes);
        public_key.extend_from_slice(&(point_bytes.len() as u32).to_be_bytes());
        public_key.extend_from_slice(point_bytes);
        Ok(public_key)
    }

    fn public_key_hash(&self) -> Result<String, String> {
        Ok(ssh_public_key_hash(
            b"ssh-mldsa87-p384",
            &self.public_key()?,
        ))
    }
    fn sign(&self, message: &[u8]) -> Result<RawSSHSignature, String> {
        // Data to be signed follows this format for SSH:
        // M' = "CompositeAlgorithmSignatures2025" || "COMPSIG-MLDSA87-ECDSA-P384-SHA512"|| 0x00 || SHA512(data)
        let label = b"COMPSIG-MLDSA87-ECDSA-P384-SHA512";
        let m_prime: Vec<u8> = [
            b"CompositeAlgorithmSignatures2025".as_slice(),
            label,
            &[0u8],
            &Sha512::digest(message),
        ]
        .concat();

        let (r, s) = self.sign_p384(&m_prime)?;
        let mut signing_key = self.expand_mldsa87_signing_key();
        let signature = Self::sign_mldsa87(&signing_key, &m_prime, label);
        signing_key.as_mut_slice().zeroize();
        let mldsa = signature?;
        Ok(RawSSHSignature::MlDsa87P384 { mldsa, r, s })
    }
}

impl MLDSA87p384Keypair {
    // Need to avoid inlining it to save stack space by calling the 2 signing steps as separate functions
    #[inline(never)]
    fn sign_p384(&self, message: &[u8]) -> Result<(Vec<u8>, Vec<u8>), String> {
        let key = self.get_p384_keypair()?;
        let signature: ecdsa::Signature = ecdsa::signature::Signer::try_sign(&key, message)
            .map_err(|e| format!("P-384 signing failed: {e}"))?;
        let (r, s) = signature.split_bytes();
        Ok((r.to_vec(), s.to_vec()))
    }

    #[inline(never)]
    fn expand_mldsa87_signing_key(&self) -> Box<ml_dsa_87::MLDSA87SigningKey> {
        let mut signing_key = Box::new(ml_dsa_87::MLDSA87SigningKey::zero());
        let mut verification_key = ml_dsa_87::MLDSA87VerificationKey::zero();
        ml_dsa_87::portable::generate_key_pair_mut(
            *self.mldsa87_seed,
            signing_key.as_ref_mut(),
            verification_key.as_ref_mut(),
        );
        signing_key
    }

    #[inline(never)]
    fn sign_mldsa87(
        signing_key: &ml_dsa_87::MLDSA87SigningKey,
        message: &[u8],
        label: &[u8],
    ) -> Result<Vec<u8>, String> {
        const SIGNATURE_LEN: usize = ml_dsa_87::MLDSA87Signature::len();

        let mut randomness = [0u8; libcrux_ml_dsa::SIGNING_RANDOMNESS_SIZE];
        OsRng
            .try_fill_bytes(&mut randomness)
            .map_err(|e| format!("Unable to generate randomness for ML-DSA-87 signature: {e}"))?;

        let mut signature = vec![0; SIGNATURE_LEN];
        ml_dsa_87::portable::sign_mut(
            signing_key,
            message,
            label,
            randomness,
            (&mut signature[..]).try_into().unwrap(),
        )
        .map_err(|e| format!("ML-DSA-87 signing failed: {e:?}"))?;
        Ok(signature)
    }

    pub fn new() -> Self {
        let mut rng = OsRng;
        let mut mldsa87_seed = Zeroizing::new([0; libcrux_ml_dsa::KEY_GENERATION_RANDOMNESS_SIZE]);
        rng.fill_bytes(mldsa87_seed.as_mut());

        let mut p384_scalar = Zeroizing::new(vec![0u8; P384_SCALAR_LEN]);
        // The private scalar must be within a specific range to be valid, retry until the rules are satisfied
        loop {
            rng.fill_bytes(p384_scalar.as_mut());
            if ecdsa::SigningKey::from_slice(&p384_scalar[..]).is_ok() {
                break;
            }
        }

        Self {
            mldsa87_seed,
            p384_scalar,
        }
    }

    pub fn get_mldsa87_keypair(&self) -> libcrux_ml_dsa::ml_dsa_87::MLDSA87KeyPair {
        libcrux_ml_dsa::ml_dsa_87::generate_key_pair(*self.mldsa87_seed)
    }

    pub fn get_p384_keypair(&self) -> Result<p384::ecdsa::SigningKey, String> {
        if self.p384_scalar.len() != P384_SCALAR_LEN {
            return Err(format!(
                "Expected {P384_SCALAR_LEN} P-384 scalar bytes, got {}",
                self.p384_scalar.len()
            ));
        }

        let signing_key = p384::ecdsa::SigningKey::from_slice(&self.p384_scalar[..])
            .map_err(|e| format!("Invalid P384 private scalar: {e}"))?;

        Ok(signing_key)
    }
}

#[derive(Serialize, Deserialize)]
pub struct MLDSA44ED25519Keypair {
    // We only need to store the seeds. From them, the private (and public key) can be generated
    pub mldsa44_seed: Zeroizing<[u8; libcrux_ml_dsa::KEY_GENERATION_RANDOMNESS_SIZE]>, // 32 bytes
    pub ed25519_seed: Zeroizing<[u8; SECRET_KEY_LENGTH]>,                              // 32 bytes
}

impl SSHKeypair for MLDSA44ED25519Keypair {
    // Raw composite public key (1344 bytes)
    // +------------------------+----------------------+
    // | ML-DSA-44 public key   | Ed25519 public key   |
    // | 1312 bytes             | 32 bytes             |
    // +------------------------+----------------------+
    fn public_key(&self) -> Result<Vec<u8>, String> {
        let mldsa_key = self.get_mldsa44_keypair();
        let mldsa_bytes = mldsa_key.verification_key.as_slice();
        let ed25519_key = self.get_ed25519_keypair().verifying_key();
        let ed25519_bytes = ed25519_key.as_bytes();

        let mut public_key = Vec::with_capacity(mldsa_bytes.len() + ed25519_bytes.len());
        public_key.extend_from_slice(mldsa_bytes);
        public_key.extend_from_slice(ed25519_bytes);
        Ok(public_key)
    }

    fn public_key_hash(&self) -> Result<String, String> {
        Ok(ssh_public_key_hash(
            b"ssh-mldsa44-ed25519",
            &self.public_key()?,
        ))
    }

    // Keep this variant's signing frame out of the shared command handler.
    #[inline(never)]
    fn sign(&self, message: &[u8]) -> Result<RawSSHSignature, String> {
        let label = b"COMPSIG-MLDSA44-Ed25519-SHA512";
        let m_prime = [
            b"CompositeAlgorithmSignatures2025".as_slice(),
            label,
            &[0u8],
            &Sha512::digest(message),
        ]
        .concat();

        let mldsa_key = self.get_mldsa44_keypair();
        let mut randomness = [0u8; libcrux_ml_dsa::SIGNING_RANDOMNESS_SIZE];
        OsRng
            .try_fill_bytes(&mut randomness)
            .map_err(|e| format!("Unable to generate randomness for ML-DSA-44 signature: {e}"))?;

        let mldsa_signature = ml_dsa_44::sign(&mldsa_key.signing_key, &m_prime, label, randomness)
            .map_err(|e| format!("ML-DSA-44 signing failed: {e:?}"))?;
        let ed25519_signature = self.get_ed25519_keypair().sign(&m_prime);

        Ok(RawSSHSignature::MlDsa44Ed25519 {
            mldsa: mldsa_signature.as_slice().to_vec(),
            ed25519: ed25519_signature.to_bytes().to_vec(),
        })
    }
}

fn ssh_public_key_hash(algorithm: &[u8], public_key: &[u8]) -> String {
    // Hash the two SSH strings in wire order, including their lengths.
    let mut hasher = Sha256::new();
    hasher.update((algorithm.len() as u32).to_be_bytes());
    hasher.update(algorithm);
    hasher.update((public_key.len() as u32).to_be_bytes());
    hasher.update(public_key);
    format!("SHA256:{}", STANDARD_NO_PAD.encode(hasher.finalize()))
}

impl MLDSA44ED25519Keypair {
    pub fn new() -> Self {
        let mut keypair = MLDSA44ED25519Keypair {
            mldsa44_seed: Zeroizing::new([0; libcrux_ml_dsa::KEY_GENERATION_RANDOMNESS_SIZE]),
            ed25519_seed: Zeroizing::new([0; SECRET_KEY_LENGTH]),
        };

        let mut rng = OsRng;
        rng.fill_bytes(keypair.ed25519_seed.as_mut());
        rng.fill_bytes(keypair.mldsa44_seed.as_mut());

        keypair
    }

    pub fn get_mldsa44_keypair(&self) -> libcrux_ml_dsa::ml_dsa_44::MLDSA44KeyPair {
        let key = libcrux_ml_dsa::ml_dsa_44::generate_key_pair(*self.mldsa44_seed);
        key
    }

    pub fn get_ed25519_keypair(&self) -> SigningKey {
        let key: SigningKey = SigningKey::from_bytes(&self.ed25519_seed);
        key
    }
}

pub fn encrypt_block(
    data: &[u8],
    encryption_key: &[u8; AES_KEY_LEN],
) -> Result<(Vec<u8>, [u8; AES_IV_LEN]), Error> {
    // Encrypt value
    let mut rng = [0u8; AES_IV_LEN];
    OsRng.fill_bytes(&mut rng);

    let nonce = Nonce::from_slice(&rng);
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(encryption_key));

    match cipher.encrypt(nonce, data) {
        Ok(cipher_text) => Ok((cipher_text, rng)),
        Err(e) => Err(e),
    }
}

pub fn decrypt_block(
    cipher_text: &[u8],
    encryption_key: &[u8; AES_KEY_LEN],
    iv: &[u8],
) -> Result<Vec<u8>, Error> {
    // Decrypt
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(encryption_key));
    let nonce = Nonce::from_slice(iv);

    cipher.decrypt(nonce, cipher_text)
}

fn get_ed25519_private_key_nvs(nvs_storage: &mut storage::Storage) -> Result<SigningKey, String> {
    let private_key_bytes = nvs_storage.nvs_read_blob(NVS_KEY_ED25519)?;
    let r: [u8; SECRET_KEY_LENGTH] = private_key_bytes
        .try_into()
        .map_err(|_| format!("Unable to decode stored private key into ED25519 private key"))?;

    // Key is zeroized on drop if the zeroize crate feature is enabled for ed25519-dalek
    Ok(SigningKey::from_bytes(&r))
}

pub fn sign_challenge(
    challenge: &[u8; NONCE_CHALLENGE_LEN],
    nvs_storage: &mut storage::Storage,
) -> Result<Signature, String> {
    let pkey = get_ed25519_private_key_nvs(nvs_storage)?;
    let signature = pkey.sign(challenge);

    Ok(signature)
}

pub fn get_ed25519_public_key_nvs(nvs_storage: &mut storage::Storage) -> Result<String, String> {
    let pkey = get_ed25519_private_key_nvs(nvs_storage)?;
    let pubkey = pkey.verifying_key();

    // Convert it into a string
    let encoded = BASE64_STANDARD.encode(pubkey.as_bytes());
    #[cfg(debug_assertions)]
    {
        println!("Public key (raw): {:?}", pubkey.as_bytes());
        println!("Public key (encoded): {:02X?}", encoded);
    }
    Ok(encoded)
}

pub fn gen_salt() -> [u8; SALT_LEN] {
    let mut buffer = [0u8; SALT_LEN]; // Create a buffer of SALT_LEN
    let mut rng = OsRng; // Create a new instance of OsRng

    rng.fill_bytes(&mut buffer); // Verified via radare to call esp_fill_random()
    buffer
}

pub fn gen_ed25519_keypair() -> SigningKey {
    let mut rng = OsRng;
    let key: SigningKey = SigningKey::generate(&mut rng);

    key
}
