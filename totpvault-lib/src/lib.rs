use std::collections::HashMap;

#[cfg(not(target_arch = "riscv32"))]
use log::debug;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

pub const CMD_SET_TIME: u8 = 0x10;
pub const CMD_CREATE: u8 = 0x11;
pub const CMD_LIST: u8 = 0x12;
pub const CMD_DELETE: u8 = 0x13;
pub const CMD_DISPLAY_CODE: u8 = 0x14;
pub const CMD_DEV_INFO: u8 = 0x15;
pub const CMD_UNLOCK_VAULT: u8 = 0x1A;
pub const CMD_INIT_VAULT: u8 = 0x1B;
pub const CMD_ATTEST: u8 = 0x1C;
pub const CMD_LOCK_VAULT: u8 = 0x1E;
pub const CMD_GET_SETTINGS: u8 = 0x1F;
pub const CMD_SET_SETTINGS: u8 = 0x1D;
pub const CMD_SSH_KEY_GENERATE: u8 = 0x30;
pub const CMD_SSH_KEY_LIST: u8 = 0x31;
pub const CMD_SSH_KEY_SIGN: u8 = 0x32;
pub const CMD_SSH_KEY_DELETE: u8 = 0x33;

pub const MSG_STATUS_MSG: u8 = 0x21;
pub const MSG_SYSINFO: u8 = 0x22;
pub const MSG_ATTESTATION_RESPONSE: u8 = 0x23;
pub const MSG_LIST_CREDS: u8 = 0x24;
pub const MSG_TOTP_CODE: u8 = 0x25;
pub const MSG_GET_SETTINGS_RESPONSE: u8 = 0x26;
pub const MSG_GET_SSH_KEYS_RESPONSE: u8 = 0x27;
pub const MSG_SSH_KEY_SIGNATURE_RESPONSE: u8 = 0x28;

pub const MIN_TOTP_SECRET_LEN: usize = 16;
pub const MAX_TOTP_SECRET_LEN: usize = 64;
pub const MAX_DOMAIN_LEN: usize = 64;
pub const MIN_DOMAIN_LEN: usize = 2;
pub const MIN_PW_LEN: usize = 12;
pub const MAX_PW_LEN: usize = 128;
const MIN_TIMESTAMP: u64 = 1728590640;
pub const MAX_SETTING_KEY_LEN: usize = 32;
pub const NONCE_CHALLENGE_LEN: usize = 64;

// Setting keys and values
pub const ALL_SETTINGS: [&str; 1] = [SETTING_AUTOLOCK];
pub const SETTING_AUTOLOCK: &str = "autolock";
pub const DISPLAY_SETTING_AUTOLOCK: &str = "auto-lock"; // User-friendly name
pub const AUTOLOCK_ON: &str = "on";
pub const AUTOLOCK_OFF: &str = "off";

pub const SUCCESS_MSG: &str = "Success!";

pub const SALT_LEN: usize = 32; // 256 bits

// Argon2id parameters for ESP32-C3: m=16 (16 KiB memory cost), t=3 iterations, p=1 thread
pub const ARGON2_M_COST: u32 = 16; // memory in KiB
pub const ARGON2_T_COST: u32 = 3; // iterations
pub const ARGON2_P_COST: u32 = 1; // parallelism (single-threaded)

pub const ENCRYPTION_MAGIC: [u8; 8] = [0xDE, 0xAD, 0xBE, 0xEF, 0xC0, 0xFF, 0xEE, 0x00];

pub const MAX_TIMESTAMP_SET_DELTA: u64 = 1024;
pub const AUTO_VAULT_LOCK_SECONDS: u64 = 600;
pub const NVS_KEY_ED25519: &str = "ED25519_KEY";

// Keyslots for SSH keys
pub const SSH_KEYSLOT_0: &str = "SSH_KEY_0";
pub const SSH_KEYSLOT_1: &str = "SSH_KEY_1";
pub const SSH_KEYSLOT_2: &str = "SSH_KEY_2";
pub const SSH_KEYSLOT_3: &str = "SSH_KEY_3";
pub const SSH_NUM_KEYSLOTS: usize = 4;
pub const MAX_SSH_SIGN_DATA_LEN: usize = 4096;
// MessagePack array header, one-byte slot index, and three-byte binary header.
pub const MAX_SSH_SIGN_PAYLOAD_LEN: usize = MAX_SSH_SIGN_DATA_LEN + 5;

pub const MAX_FAILED_AUTH_ATTEMPTS: u32 = 5;
pub const LOGIN_COOLDOWN_SECS: u32 = 60;
pub const LOGIN_COOLDOWN_WINDOW_SECS: u32 = 60;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum SSHKeyAlgorithm {
    Ed25519 = 1,
    MlDsa44Ed25519 = 2,
    MlDsa87P384 = 3,
}

fn print_debug_msg(_msg: String) {
    // For the desktop
    #[cfg(not(target_arch = "riscv32"))]
    {
        debug!("{}", _msg);
    }

    // For the ESP32
    #[cfg(all(target_arch = "riscv32", debug_assertions))]
    {
        println!("{}", _msg);
    }
}

pub trait Message {
    fn validate(&self) -> bool;
    fn message_type_byte(&self) -> u8;
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct Setting {
    pub key: String,
    pub value: String,
}

#[derive(Serialize, Deserialize, Debug, Zeroize, ZeroizeOnDrop)]
pub struct CreateEntryMsg {
    pub domain_name: String,
    pub totp_secret: String,
}

#[derive(Serialize, Deserialize, Debug, Zeroize, ZeroizeOnDrop)]
pub struct UnlockMsg {
    pub password: String,
}

#[derive(Serialize, Deserialize, Debug)]
pub struct SetTimeMsg {
    pub unix_timestamp: u64,
}

#[derive(Serialize, Deserialize, Debug)]
pub struct DeleteEntryMsg {
    pub domain_name: String,
}

#[derive(Serialize, Deserialize, Debug, Zeroize, ZeroizeOnDrop)]
pub struct InitVaultMsg {
    pub password: String,
}

#[derive(Serialize, Deserialize, Debug)]
pub struct DisplayCodeMsg {
    pub domain_name: String,
}

#[derive(Serialize, Deserialize, Debug)]
pub struct AuthenticateChallengeMsg {
    pub nonce_challenge: String,
}

#[derive(Serialize, Deserialize, Debug)]
pub struct CredentialInfo {
    pub domain_name: String,
    pub slot_id: u8,
}

#[derive(Serialize, Deserialize, Debug)]
pub struct CredentialListMsg {
    pub credentials: Vec<CredentialInfo>,
}

#[derive(Serialize, Deserialize, Debug)]
pub struct TOTPCodeMsg {
    pub totp_code: String,
    pub system_timestamp: u64, // Send the system timestamp so the host can verify if things are out of sync
}

#[derive(Serialize, Deserialize, Debug)]
pub struct SystemInfoMsg {
    pub total_slots: u8,
    pub used_slots: u8,
    pub free_slots: u8,
    pub current_timestamp: u64,
    pub version_str: String,
    pub vault_unlocked: bool,
    pub public_key: String, // Base64 encoded
    pub hw_mac: String,
}

#[derive(Serialize, Deserialize, Debug)]
pub struct StatusMsg {
    pub error: bool,
    pub message: String,
}

#[derive(Serialize, Deserialize, Debug)]
pub struct AttestationResponseMsg {
    pub message: String, // Base64 encoded
}

#[derive(Serialize, Deserialize, Debug)]
pub struct GetSettingMsg {
    pub key: String,
}

#[derive(Serialize, Deserialize, Debug)]
pub struct SetSettingMsg {
    pub key: String,
    pub value: String,
}

#[derive(Serialize, Deserialize, Debug)]
pub struct GetSettingsResponseMsg {
    pub settings: HashMap<String, String>,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct SSHKeyInfo {
    pub slot_id: u8,
    pub algorithm: SSHKeyAlgorithm,
    pub public_key: Vec<u8>,
    pub public_key_hash: String,
}

#[derive(Serialize, Deserialize, Debug)]
pub struct GetSSHKeysResponseMsg {
    pub keys: Vec<SSHKeyInfo>,
}

#[derive(Serialize, Deserialize, Debug)]
pub struct GenerateSSHKeyMsg {
    pub algorithm: SSHKeyAlgorithm,
}

#[derive(Serialize, Deserialize, Debug)]
pub struct DeleteSSHKeyMsg {
    pub key_index: u8,
}

impl Message for DeleteSSHKeyMsg {
    fn validate(&self) -> bool {
        !(self.key_index > (SSH_NUM_KEYSLOTS as u8 - 1))
    }
    fn message_type_byte(&self) -> u8 {
        CMD_SSH_KEY_DELETE
    }
}

#[derive(Serialize, Deserialize, Debug)]
pub struct SignSSHKeyMsg {
    pub key_slot: u8,
    #[serde(with = "serde_bytes")]
    pub data: Vec<u8>,
}

#[derive(Serialize, Deserialize, Debug)]
pub enum RawSSHSignature {
    Ed25519 {
        #[serde(with = "serde_bytes")]
        signature: Vec<u8>,
    },
    MlDsa44Ed25519 {
        #[serde(with = "serde_bytes")]
        mldsa: Vec<u8>,
        #[serde(with = "serde_bytes")]
        ed25519: Vec<u8>,
    },
    MlDsa87P384 {
        #[serde(with = "serde_bytes")]
        mldsa: Vec<u8>,
        #[serde(with = "serde_bytes")]
        r: Vec<u8>,
        #[serde(with = "serde_bytes")]
        s: Vec<u8>,
    },
}

#[derive(Serialize, Deserialize, Debug)]
pub struct SignSSHKeyResponse {
    pub signature: RawSSHSignature,
}

impl Message for SignSSHKeyMsg {
    fn validate(&self) -> bool {
        usize::from(self.key_slot) < SSH_NUM_KEYSLOTS
            && self.data.len() <= MAX_SSH_SIGN_DATA_LEN
    }
    fn message_type_byte(&self) -> u8 {
        CMD_SSH_KEY_SIGN
    }
}

impl Message for SignSSHKeyResponse {
    fn validate(&self) -> bool {
        true
    }
    fn message_type_byte(&self) -> u8 {
        MSG_SSH_KEY_SIGNATURE_RESPONSE
    }
}

impl Message for GenerateSSHKeyMsg {
    fn validate(&self) -> bool {
        self.algorithm == SSHKeyAlgorithm::MlDsa87P384
            || self.algorithm == SSHKeyAlgorithm::MlDsa44Ed25519
            || self.algorithm == SSHKeyAlgorithm::Ed25519
    }
    fn message_type_byte(&self) -> u8 {
        CMD_SSH_KEY_GENERATE
    }
}
impl Message for TOTPCodeMsg {
    fn validate(&self) -> bool {
        true
    }
    fn message_type_byte(&self) -> u8 {
        MSG_TOTP_CODE
    }
}

impl Message for AttestationResponseMsg {
    fn validate(&self) -> bool {
        true
    }
    fn message_type_byte(&self) -> u8 {
        MSG_ATTESTATION_RESPONSE
    }
}

impl Message for SystemInfoMsg {
    fn validate(&self) -> bool {
        true
    }
    fn message_type_byte(&self) -> u8 {
        MSG_SYSINFO
    }
}

impl Message for CredentialListMsg {
    fn validate(&self) -> bool {
        true
    }
    fn message_type_byte(&self) -> u8 {
        MSG_LIST_CREDS
    }
}

impl Message for StatusMsg {
    fn validate(&self) -> bool {
        true
    }
    fn message_type_byte(&self) -> u8 {
        MSG_STATUS_MSG
    }
}

impl Message for AuthenticateChallengeMsg {
    fn validate(&self) -> bool {
        if self.nonce_challenge.len() > 100 || self.nonce_challenge.len() < 63 {
            // Base64 encoding means length changes, so a bit of leeway here
            print_debug_msg(format!(
                "Nonce size of {} is != {}",
                self.nonce_challenge.len(),
                NONCE_CHALLENGE_LEN
            ));
            return false;
        }
        true
    }
    fn message_type_byte(&self) -> u8 {
        CMD_ATTEST
    }
}

impl Message for GetSettingMsg {
    fn validate(&self) -> bool {
        self.key.len() > 0 && self.key.len() < MAX_SETTING_KEY_LEN
    } // No fields to validate
    fn message_type_byte(&self) -> u8 {
        CMD_GET_SETTINGS
    }
}

impl Message for SetSettingMsg {
    fn validate(&self) -> bool {
        if self.key.is_empty()
            || self.value.is_empty()
            || self.value.len() > MAX_SETTING_KEY_LEN
            || self.key.len() > MAX_SETTING_KEY_LEN
        {
            print_debug_msg(format!(
                "Setting key or value cannot be empty nor can it be greater than {} bytes",
                MAX_SETTING_KEY_LEN
            ));
            return false;
        }
        // Validate known settings
        match self.key.as_str() {
            SETTING_AUTOLOCK => {
                if self.value.as_str() == AUTOLOCK_ON || self.value.as_str() == AUTOLOCK_OFF {
                    true
                } else {
                    print_debug_msg(format!(
                        "Invalid value for {}: {}",
                        SETTING_AUTOLOCK, self.value
                    ));
                    false
                }
            }
            _ => {
                print_debug_msg(format!("Unknown setting key: {}", self.key));
                false
            }
        }
    }
    fn message_type_byte(&self) -> u8 {
        CMD_SET_SETTINGS
    }
}

impl Message for GetSettingsResponseMsg {
    fn validate(&self) -> bool {
        true
    } // No specific validation for the response message itself
    fn message_type_byte(&self) -> u8 {
        MSG_GET_SETTINGS_RESPONSE
    }
}

// Returns the user-friendly display name for a given internal setting key since the NVS name has to be short due to max len of NVS keys
pub fn get_setting_display_name(key: &str) -> &str {
    match key {
        SETTING_AUTOLOCK => DISPLAY_SETTING_AUTOLOCK,
        _ => key, // Return the key itself if no specific display name is found
    }
}

impl Message for DeleteEntryMsg {
    fn validate(&self) -> bool {
        if self.domain_name.len() > MAX_DOMAIN_LEN || self.domain_name.len() < MIN_DOMAIN_LEN {
            print_debug_msg(format!(
                "Domain name is > {} bytes or < {} bytes!",
                MAX_DOMAIN_LEN, MIN_DOMAIN_LEN
            ));
            return false;
        }
        true
    }
    fn message_type_byte(&self) -> u8 {
        CMD_DELETE
    }
}

impl Message for SetTimeMsg {
    fn validate(&self) -> bool {
        // Check if the timestamp is something valid (later than 10/10/2024)
        if self.unix_timestamp < MIN_TIMESTAMP {
            print_debug_msg(format!(
                "UNIX timestamp {} is less than {}",
                self.unix_timestamp, MIN_TIMESTAMP
            ));
            return false;
        }
        true
    }
    fn message_type_byte(&self) -> u8 {
        CMD_SET_TIME
    }
}

impl Message for UnlockMsg {
    fn validate(&self) -> bool {
        if self.password.len() < MIN_PW_LEN || self.password.len() > MAX_PW_LEN {
            print_debug_msg(format!(
                "Password length is > {} or < {} bytes!",
                MAX_PW_LEN, MIN_PW_LEN
            ));
            return false;
        }
        true
    }
    fn message_type_byte(&self) -> u8 {
        CMD_UNLOCK_VAULT
    }
}

impl Message for InitVaultMsg {
    fn validate(&self) -> bool {
        if self.password.len() < MIN_PW_LEN || self.password.len() > MAX_PW_LEN {
            print_debug_msg(format!(
                "Password length is > {} or < {} bytes!",
                MAX_PW_LEN, MIN_PW_LEN
            ));
            return false;
        }
        // Check if password is valid ASCII
        self.password.chars().all(|c| c.is_ascii())
    }
    fn message_type_byte(&self) -> u8 {
        CMD_INIT_VAULT
    }
}

pub fn validate_totp_secret(totp_secret: &str) -> Result<(), String> {
    if totp_secret.len() > MAX_TOTP_SECRET_LEN || totp_secret.len() < MIN_TOTP_SECRET_LEN {
        return Err(format!(
            "TOTP secret is > {} bytes or < {} bytes!",
            MAX_TOTP_SECRET_LEN, MIN_TOTP_SECRET_LEN
        ));
    }

    // Finally, make sure that the TOTP library can encode it
    if let Ok(totp_secret_parsed) = totp_rs::Secret::Encoded(totp_secret.to_string()).to_bytes() {
        match totp_rs::TOTP::new(totp_rs::Algorithm::SHA1, 6, 1, 30, totp_secret_parsed) {
            Ok(_) => Ok(()),
            Err(e) => Err(format!("TOTP Secret is invalid: {}", e)),
        }
    } else {
        Err("TOTP Secret is invalid".to_string())
    }
}

impl Message for CreateEntryMsg {
    fn validate(&self) -> bool {
        if self.domain_name.len() > MAX_DOMAIN_LEN || self.domain_name.len() < MIN_DOMAIN_LEN {
            print_debug_msg(format!(
                "Domain name is > {} bytes or < {} bytes!",
                MAX_DOMAIN_LEN, MIN_DOMAIN_LEN
            ));
            return false;
        }

        match validate_totp_secret(self.totp_secret.as_str()) {
            Ok(()) => true,
            Err(e) => {
                print_debug_msg(format!("TOTP secret is invalid: {}", e));
                false
            }
        }
    }
    fn message_type_byte(&self) -> u8 {
        CMD_CREATE
    }
}

impl Message for DisplayCodeMsg {
    fn validate(&self) -> bool {
        if self.domain_name.len() > MAX_DOMAIN_LEN || self.domain_name.len() < MIN_DOMAIN_LEN {
            print_debug_msg(format!(
                "Domain name is > {MAX_DOMAIN_LEN} bytes or < {MIN_DOMAIN_LEN} bytes!"
            ));
            return false;
        }
        true
    }
    fn message_type_byte(&self) -> u8 {
        CMD_DISPLAY_CODE
    }
}

impl Message for GetSSHKeysResponseMsg {
    fn validate(&self) -> bool {
        true
    }
    fn message_type_byte(&self) -> u8 {
        MSG_GET_SSH_KEYS_RESPONSE
    }
}
