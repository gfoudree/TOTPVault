use ed25519_dalek::SECRET_KEY_LENGTH;
use serde::{Deserialize, Serialize};
use totpvault_lib::{
    RawSSHSignature, SSH_KEYSLOT_0, SSH_KEYSLOT_1, SSH_KEYSLOT_2, SSH_KEYSLOT_3, SSH_NUM_KEYSLOTS,
    SSHKeyAlgorithm,
};
use zeroize::Zeroizing;

use crate::{
    crypto::{AES_KEY_LEN, Ed25519Keypair, MLDSA44ED25519Keypair, MLDSA87p384Keypair},
    storage,
};

#[cfg(test)]
#[path = "tests.rs"]
pub(crate) mod tests;

pub trait SSHKeypair {
    fn sign(&self, message: &[u8]) -> Result<RawSSHSignature, String>;
    // fn verify(&self, message: &[u8]) -> Result<(), String>;
    fn public_key(&self) -> Result<Vec<u8>, String>;
    fn public_key_hash(&self) -> Result<String, String>;
}

#[derive(Serialize, Deserialize)]
pub enum SSHPrivateKey {
    Ed25519(Ed25519Keypair),
    MLDSA44Ed25519(MLDSA44ED25519Keypair),
    MLDSA87p384(MLDSA87p384Keypair),
}

#[derive(Serialize, Deserialize)]
pub struct SSHKeySlot {
    pub in_use: bool,
    pub private_key: SSHPrivateKey,
}

impl SSHKeySlot {
    pub fn algorithm(&self) -> SSHKeyAlgorithm {
        match &self.private_key {
            SSHPrivateKey::Ed25519(_) => SSHKeyAlgorithm::Ed25519,
            SSHPrivateKey::MLDSA44Ed25519(_) => SSHKeyAlgorithm::MlDsa44Ed25519,
            SSHPrivateKey::MLDSA87p384(_) => SSHKeyAlgorithm::MlDsa87P384,
        }
    }

    pub fn public_key_hash(&self) -> Result<String, String> {
        if !self.in_use {
            return Err("SSH key slot is empty".to_string());
        }
        match &self.private_key {
            SSHPrivateKey::Ed25519(key) => key.public_key_hash(),
            SSHPrivateKey::MLDSA44Ed25519(key) => key.public_key_hash(),
            SSHPrivateKey::MLDSA87p384(key) => key.public_key_hash(),
        }
    }
    pub fn public_key(&self) -> Result<Vec<u8>, String> {
        if !self.in_use {
            return Err("SSH key slot is empty".to_string());
        }
        match &self.private_key {
            SSHPrivateKey::Ed25519(key) => key.public_key(),
            SSHPrivateKey::MLDSA44Ed25519(key) => key.public_key(),
            SSHPrivateKey::MLDSA87p384(key) => key.public_key(),
        }
    }
    pub fn sign(&self, message: &[u8]) -> Result<RawSSHSignature, String> {
        if !self.in_use {
            return Err("SSH key slot is empty".to_string());
        }
        match &self.private_key {
            SSHPrivateKey::Ed25519(key) => key.sign(message),
            SSHPrivateKey::MLDSA44Ed25519(key) => key.sign(message),
            SSHPrivateKey::MLDSA87p384(key) => key.sign(message),
        }
    }
}

pub struct SSHKeys<'a> {
    nvs_handle: &'a mut storage::Storage,
    encryption_key: &'a [u8; AES_KEY_LEN],
}

impl<'a> SSHKeys<'a> {
    pub fn new(
        nvs_handle: &'a mut storage::Storage,
        encryption_key: &'a [u8; AES_KEY_LEN],
    ) -> Self {
        SSHKeys {
            nvs_handle,
            encryption_key,
        }
    }

    pub fn get_key(&mut self, keyslot: u8) -> Result<SSHKeySlot, String> {
        self.read_slot(keyslot)?
            .ok_or_else(|| format!("SSH key slot {keyslot} is empty"))
    }

    pub(crate) fn read_slot(&mut self, keyslot: u8) -> Result<Option<SSHKeySlot>, String> {
        let nvs_key = nvs_key_for_slot(keyslot)?;
        let Some(plaintext) = self
            .nvs_handle
            .nvs_read_optional_blob_encrypted(nvs_key, self.encryption_key)?
        else {
            return Ok(None);
        };
        let plaintext = Zeroizing::new(plaintext);
        let key_entry: SSHKeySlot = bincode::deserialize(plaintext.as_slice())
            .map_err(|e| format!("Error deserializing SSH key in slot {keyslot}: {e}"))?;

        // Verify the p384 scalar was deserialized since it's a Vec<u8>
        if key_entry.in_use
            && let SSHPrivateKey::MLDSA87p384(key) = &key_entry.private_key
        {
            key.get_p384_keypair()
                .map_err(|e| format!("Invalid SSH key in slot {keyslot}: {e}"))?;
        }
        Ok(Some(key_entry))
    }

    pub fn set_key(&mut self, keyslot: u8, key: &SSHKeySlot) -> Result<(), String> {
        let nvs_key = nvs_key_for_slot(keyslot)?;
        let plaintext = Zeroizing::new(
            bincode::serialize(key)
                .map_err(|e| format!("Error serializing SSH key in slot {keyslot}: {e}"))?,
        );
        self.nvs_handle
            .nvs_write_blob_encrypted(nvs_key, plaintext.as_slice(), self.encryption_key)
    }

    pub fn get_keys(&mut self) -> Result<Vec<(u8, SSHKeySlot)>, String> {
        let mut keys = Vec::with_capacity(SSH_NUM_KEYSLOTS);

        for slot in 0..SSH_NUM_KEYSLOTS {
            if let Some(key) = self.read_slot(slot as u8)?
                && key.in_use
            {
                keys.push((slot as u8, key));
            }
        }

        Ok(keys)
    }

    pub fn clear_key(&mut self, keyslot: u8) -> Result<(), String> {
        // Replace the active record with an unused slot containing a zero seed.
        // The previous encrypted record can remain in flash until NVS reclaims it.
        self.set_key(
            keyslot,
            &SSHKeySlot {
                in_use: false,
                private_key: SSHPrivateKey::Ed25519(Ed25519Keypair {
                    ed25519_seed: Zeroizing::new([0; SECRET_KEY_LENGTH]),
                }),
            },
        )
    }
}

fn nvs_key_for_slot(slot: u8) -> Result<&'static str, String> {
    match slot {
        0 => Ok(SSH_KEYSLOT_0),
        1 => Ok(SSH_KEYSLOT_1),
        2 => Ok(SSH_KEYSLOT_2),
        3 => Ok(SSH_KEYSLOT_3),
        _ => Err(format!("Invalid SSH key slot {slot}")),
    }
}
