use ed25519_dalek::{Signer, SigningKey};
use esp_idf_svc::nvs::EspDefaultNvsPartition;
use p384::ecdsa::{
    self,
    signature::{Signer as P384Signer, Verifier},
};
use totpvault_lib::SSH_NUM_KEYSLOTS;
use zeroize::Zeroizing;

use super::{SSHKeySlot, SSHKeys, SSHPrivateKey, nvs_key_for_slot};
use crate::{
    crypto::{AES_KEY_LEN, Ed25519Keypair, MLDSA44ED25519Keypair, MLDSA87p384Keypair},
    storage::Storage,
};

const MESSAGE: &[u8] = b"TOTP Vault SSH storage round trip";

pub(crate) fn run() {
    let partition = EspDefaultNvsPartition::take().expect("initialize test NVS");
    let mut storage = Storage::new(partition).expect("open test NVS");
    let encryption_key = [0x42; AES_KEY_LEN];

    let ed25519 = Ed25519Keypair::new();
    let ed25519_public = SigningKey::from_bytes(&ed25519.ed25519_seed).verifying_key();
    let mldsa44_ed25519 = MLDSA44ED25519Keypair::new();
    let hybrid_ed25519_public = mldsa44_ed25519.get_ed25519_keypair().verifying_key();
    let mldsa87_p384 = MLDSA87p384Keypair::new();
    let p384_public = *mldsa87_p384.get_p384_keypair().unwrap().verifying_key();

    let keys = [
        SSHKeySlot {
            in_use: true,
            private_key: SSHPrivateKey::Ed25519(ed25519),
        },
        SSHKeySlot {
            in_use: true,
            private_key: SSHPrivateKey::MLDSA44Ed25519(mldsa44_ed25519),
        },
        SSHKeySlot {
            in_use: true,
            private_key: SSHPrivateKey::MLDSA87p384(mldsa87_p384),
        },
        SSHKeySlot {
            in_use: true,
            private_key: SSHPrivateKey::Ed25519(Ed25519Keypair::new()),
        },
    ];
    {
        let mut store = SSHKeys::new(&mut storage, &encryption_key);
        for (slot, key) in keys.iter().enumerate() {
            store.set_key(slot as u8, key).expect("store SSH key");
        }
    }

    let mut store = SSHKeys::new(&mut storage, &encryption_key);
    let [(_, ed25519), (_, mldsa44_ed25519), (_, mldsa87_p384), _]: [(u8, SSHKeySlot); 4] = store
        .get_keys()
        .expect("retrieve SSH keys")
        .try_into()
        .unwrap_or_else(|_| panic!("expected four SSH keys"));

    let SSHPrivateKey::Ed25519(key) = ed25519.private_key else {
        panic!("expected Ed25519");
    };
    let signature = SigningKey::from_bytes(&key.ed25519_seed).sign(MESSAGE);
    ed25519_public.verify_strict(MESSAGE, &signature).unwrap();

    let SSHPrivateKey::MLDSA44Ed25519(key) = mldsa44_ed25519.private_key else {
        panic!("expected ML-DSA-44 + Ed25519");
    };
    let signature = key.get_ed25519_keypair().sign(MESSAGE);
    hybrid_ed25519_public
        .verify_strict(MESSAGE, &signature)
        .unwrap();
    let SSHPrivateKey::MLDSA44Ed25519(original) = &keys[1].private_key else {
        unreachable!();
    };
    assert!(key.mldsa44_seed[..] == original.mldsa44_seed[..]);

    let SSHPrivateKey::MLDSA87p384(key) = mldsa87_p384.private_key else {
        panic!("expected ML-DSA-87 + P-384");
    };
    let signature: ecdsa::Signature = P384Signer::sign(&key.get_p384_keypair().unwrap(), MESSAGE);
    p384_public.verify(MESSAGE, &signature).unwrap();
    let SSHPrivateKey::MLDSA87p384(original) = &keys[2].private_key else {
        unreachable!();
    };
    assert!(key.mldsa87_seed[..] == original.mldsa87_seed[..]);

    assert!(store.get_key(SSH_NUM_KEYSLOTS as u8).is_err());
    let wrong_key = [0x43; AES_KEY_LEN];
    assert!(SSHKeys::new(&mut storage, &wrong_key).get_key(0).is_err());

    let last_slot = 3;
    let mut invalid = key;
    invalid.p384_scalar.pop();
    let fixture = SSHKeySlot {
        in_use: true,
        private_key: SSHPrivateKey::MLDSA87p384(invalid),
    };
    let plaintext = Zeroizing::new(bincode::serialize(&fixture).unwrap());
    storage
        .nvs_write_blob_encrypted(
            nvs_key_for_slot(last_slot).unwrap(),
            plaintext.as_slice(),
            &encryption_key,
        )
        .expect("store invalid scalar fixture");
    let mut store = SSHKeys::new(&mut storage, &encryption_key);
    assert!(matches!(store.get_key(last_slot), Err(err) if err.contains("P-384 scalar bytes")));

    store.clear_key(last_slot).expect("clear SSH key slot");
    let cleared = store.get_key(last_slot).expect("read cleared SSH slot");
    assert!(!cleared.in_use);
    assert!(cleared.public_key().is_err());
    let SSHPrivateKey::Ed25519(empty) = cleared.private_key else {
        panic!("expected an empty Ed25519 record");
    };
    assert!(empty.ed25519_seed.iter().all(|&byte| byte == 0));
    assert_eq!(store.get_keys().expect("list occupied SSH slots").len(), 3);

    log::info!("SSH key generation and NVS round-trip tests passed");
}
