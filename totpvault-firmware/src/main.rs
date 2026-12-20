use std::{
    cell::Cell,
    collections::HashMap,
    fmt::Debug,
    time::{Duration, Instant},
};

use argon2::{Algorithm, Argon2, Params, Version};
use base64::{Engine, prelude::BASE64_STANDARD};
use chrono::Utc;
use critical_section::Mutex;
use ed25519_dalek::SECRET_KEY_LENGTH;
use esp_idf_svc::{
    hal::{
        gpio::{AnyIOPin, Gpio10, InterruptType, Output, PinDriver, Pull},
        prelude::Peripherals,
        reset::restart,
        timer::{TimerConfig, TimerDriver},
        uart,
        units::Hertz,
    },
    nvs::{EspDefaultNvsPartition, EspNvsPartition, NvsDefault},
    sys,
};
use esp_idf_sys::{ESP_OK, esp_efuse_mac_get_default};
use log::{error, info};
use rmp_serde::Serializer;
use serde::Serialize;
use subtle::ConstantTimeEq;
use totpvault_lib::{
    ALL_SETTINGS, ARGON2_M_COST, ARGON2_P_COST, ARGON2_T_COST, AUTO_VAULT_LOCK_SECONDS,
    AUTOLOCK_OFF, AUTOLOCK_ON, AttestationResponseMsg, AuthenticateChallengeMsg, CMD_ATTEST,
    CMD_CREATE, CMD_DELETE, CMD_DEV_INFO, CMD_DISPLAY_CODE, CMD_GET_SETTINGS, CMD_INIT_VAULT,
    CMD_LIST, CMD_LOCK_VAULT, CMD_SET_SETTINGS, CMD_SET_TIME, CMD_SSH_KEY_DELETE,
    CMD_SSH_KEY_GENERATE, CMD_SSH_KEY_LIST, CMD_SSH_KEY_SIGN, CMD_UNLOCK_VAULT, CreateEntryMsg,
    CredentialInfo, CredentialListMsg, DeleteEntryMsg, DeleteSSHKeyMsg, DisplayCodeMsg,
    ENCRYPTION_MAGIC, GenerateSSHKeyMsg, GetSSHKeysResponseMsg, GetSettingsResponseMsg,
    InitVaultMsg, LOGIN_COOLDOWN_SECS, LOGIN_COOLDOWN_WINDOW_SECS, MAX_FAILED_AUTH_ATTEMPTS,
    MAX_SSH_SIGN_PAYLOAD_LEN, MAX_TIMESTAMP_SET_DELTA, Message, NONCE_CHALLENGE_LEN,
    NVS_KEY_ED25519, SALT_LEN, SETTING_AUTOLOCK, SSH_NUM_KEYSLOTS,
    SSHKeyAlgorithm::{Ed25519, MlDsa44Ed25519, MlDsa87P384},
    SSHKeyInfo, SUCCESS_MSG, SetSettingMsg, SetTimeMsg, SignSSHKeyMsg, SignSSHKeyResponse,
    StatusMsg, SystemInfoMsg, TOTPCodeMsg, UnlockMsg,
};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::{
    credential::{Credential, MAX_CREDENTIALS},
    crypto::{
        AES_KEY_LEN, Ed25519Keypair, MLDSA44ED25519Keypair, MLDSA87p384Keypair,
        gen_ed25519_keypair, gen_salt, get_ed25519_public_key_nvs, sign_challenge,
    },
    ssh_keys::{SSHKeySlot, SSHKeys, SSHPrivateKey},
};

mod credential;
mod crypto;
mod ssh_keys;
mod storage;

// Static (global) variable for 'static lifetime. Mutex for safety, Cell<bool> allows multiple mutable references by only allowing 'interior mutability'
static VAULT_STATUS_UNLOCKED: Mutex<Cell<bool>> = Mutex::new(Cell::new(false));

#[derive(Zeroize, ZeroizeOnDrop)] // Have key zeroize on all dropped paths
struct System {
    time_set: bool,
    key: [u8; 32],

    // Authentication rate limiters
    auth_window_ts: i64,
    auth_counter: u32,
    auth_block_until: i64,

    #[zeroize(skip)]
    settings: HashMap<String, String>,
    #[zeroize(skip)]
    nvs_storage: storage::Storage,
    #[zeroize(skip)]
    nvs_partition_handle: EspNvsPartition<NvsDefault>,
}

impl System {
    fn list_ssh_keys(&mut self) -> Result<GetSSHKeysResponseMsg, String> {
        if !get_vault_unlock_status() {
            return Err("Vault Locked!".to_string());
        }

        let mut ssh_keys = SSHKeys::new(&mut self.nvs_storage, &self.key);
        let keys = ssh_keys
            .get_keys()
            .map_err(|e| format!("Unable to get SSH keys from NVS: {e}"))?;
        let mut keys_list: Vec<SSHKeyInfo> = Vec::new();

        // Get all the keys, make sure we can parse the public key and the hash
        for (slot_id, key) in keys {
            if let (Ok(public_key), Ok(public_key_hash)) = (key.public_key(), key.public_key_hash())
            {
                keys_list.push(SSHKeyInfo {
                    slot_id,
                    algorithm: key.algorithm(),
                    public_key,
                    public_key_hash,
                });
            }
        }

        Ok(GetSSHKeysResponseMsg { keys: keys_list })
    }

    fn sign_ssh_key(&mut self, payload: &[u8]) -> Result<SignSSHKeyResponse, String> {
        if !get_vault_unlock_status() {
            return Err("Vault locked!".to_string());
        }
        let msg = rmp_serde::from_slice::<SignSSHKeyMsg>(payload)
            .map_err(|_| "Invalid SignSSHKeyMsg".to_string())?;
        if !msg.validate() {
            return Err("Invalid SignSSHKeyMsg".to_string());
        }

        // Pull the keypair for the slot specified to be used for signing
        let mut ssh_keys = SSHKeys::new(&mut self.nvs_storage, &self.key);
        let signing_key = ssh_keys.get_key(msg.key_slot)?;
        let signature = signing_key.sign(&msg.data)?;
        Ok(SignSSHKeyResponse {
            signature: signature,
        })
    }
    fn delete_ssh_key(&mut self, payload: &[u8]) -> Result<(), String> {
        if !get_vault_unlock_status() {
            return Err("Vault locked!".to_string());
        }

        let msg = rmp_serde::from_slice::<DeleteSSHKeyMsg>(payload)
            .map_err(|_| "Invalid DeleteSSHKeyMsg".to_string())?;
        if !msg.validate() {
            return Err("Invalid DeleteSSHKeyMsg".to_string());
        }

        // Delete the slot
        let mut ssh_keys = SSHKeys::new(&mut self.nvs_storage, &self.key);
        ssh_keys.clear_key(msg.key_index)
    }

    fn generate_ssh_key(&mut self, payload: &[u8]) -> Result<(), String> {
        if !get_vault_unlock_status() {
            return Err("Vault Locked!".to_string());
        }

        let msg = rmp_serde::from_slice::<GenerateSSHKeyMsg>(payload)
            .map_err(|_| "Invalid GenerateSSHKeyMsg".to_string())?;
        if !msg.validate() {
            return Err("Invalid GenerateSSHKeyMsg".to_string());
        }

        let mut ssh_keys = SSHKeys::new(&mut self.nvs_storage, &self.key);
        let mut avail_slot = None;
        for i in 0..SSH_NUM_KEYSLOTS {
            if !ssh_keys.read_slot(i as u8)?.is_some_and(|slot| slot.in_use) {
                avail_slot = Some(i);
                break;
            }
        }

        let key_slot = avail_slot.ok_or_else(|| "No available SSH key slots".to_string())?;

        let keypair = match msg.algorithm {
            Ed25519 => SSHPrivateKey::Ed25519(Ed25519Keypair::new()),
            MlDsa44Ed25519 => SSHPrivateKey::MLDSA44Ed25519(MLDSA44ED25519Keypair::new()),
            MlDsa87P384 => SSHPrivateKey::MLDSA87p384(MLDSA87p384Keypair::new()),
        };

        ssh_keys
            .set_key(
                key_slot as u8,
                &SSHKeySlot {
                    in_use: true,
                    private_key: keypair,
                },
            )
            .map_err(|err| {
                format!(
                    "Error creating SSH private key for slot {key_slot} with algorithm {:?}: {err}",
                    msg.algorithm,
                )
            })
    }

    fn new(nvs_partition: EspNvsPartition<NvsDefault>) -> System {
        System {
            time_set: false,
            key: [0; 32],
            auth_window_ts: 0,
            auth_counter: 0,
            auth_block_until: 0,
            settings: HashMap::new(),
            nvs_storage: storage::Storage::new(nvs_partition.clone()).unwrap(),
            nvs_partition_handle: nvs_partition,
        }
    }

    fn load_settings(&mut self) {
        // Iterate through all of the known settings by their NVS keys
        for key in ALL_SETTINGS {
            match self.nvs_storage.nvs_read_setting(key) {
                Ok(value) => {
                    self.settings.insert(key.to_string(), value);
                }
                Err(_) => {
                    // If setting not found in the NVS, initialize with default and save
                    let default_value = match key {
                        SETTING_AUTOLOCK => AUTOLOCK_OFF,
                        _ => {
                            error!("Unknown setting key during load: {}", key);
                            continue; // Skip unknown settings
                        }
                    };
                    if let Err(write_err) = self.nvs_storage.nvs_write_setting(key, default_value) {
                        error!(
                            "Failed to write default setting {} = {}: {}",
                            key, default_value, write_err
                        );
                    } else {
                        self.settings
                            .insert(key.to_string(), default_value.to_string());
                    }
                }
            }
        }
    }

    /// Updates a K-V setting in the NVS and live system state. Returns the previous value of the setting
    fn set_setting(&mut self, set_msg: &SetSettingMsg) -> Result<String, String> {
        if !set_msg.validate() {
            return Err("Invalid setting key or value".to_string());
        }

        // Get current value of the setting
        let cur_val = self.settings.get(&set_msg.key).unwrap().clone();

        // Update in NVS
        self.nvs_storage
            .nvs_write_setting(&set_msg.key, &set_msg.value)?;

        // Update in current system state
        self.settings
            .insert(set_msg.key.to_string(), set_msg.value.clone());

        Ok(cur_val.to_string())
    }

    fn get_all_settings(&self) -> GetSettingsResponseMsg {
        GetSettingsResponseMsg {
            settings: self.settings.clone(),
        }
    }

    fn setup_ed25519(&mut self) -> Result<(), String> {
        let mut secret_bytes: [u8; SECRET_KEY_LENGTH] = gen_ed25519_keypair().to_bytes();
        self.nvs_storage
            .nvs_write_blob(NVS_KEY_ED25519, &secret_bytes)?;
        secret_bytes.zeroize();
        Ok(())
    }

    fn init_vault(&mut self, cmd_buf: &[u8; 512], read_bytes: usize) -> Result<(), String> {
        let init_msg = rmp_serde::from_slice::<InitVaultMsg>(&cmd_buf[1..read_bytes])
            .map_err(|e| format!("Invalid InitVault message: {}", e))?;

        if !init_msg.validate() {
            return Err("Invalid InitVault message".to_string());
        }

        // Lock the vault and zeroize the key before re-initializing.
        // This handles the case where init_vault is called while the vault is already unlocked.
        critical_section::with(|cs| VAULT_STATUS_UNLOCKED.borrow(cs).set(false));
        self.key.zeroize();

        // Erase NVS partition
        self.nvs_storage
            .format_nvs_partition(self.nvs_partition_handle.clone())?;
        self.setup_ed25519()?;

        // Generate encryption salt and store it in the database
        let salt = gen_salt();
        self.nvs_storage.nvs_write_blob("salt", &salt)?;

        // Derive the encryption key
        let enc_key = Self::derive_encryption_key(init_msg.password.as_str(), &salt)?;

        // Wipe all entries
        for i in 0..MAX_CREDENTIALS {
            Credential::init_credential(i, &mut self.nvs_storage)?;
        }

        // Init metadata
        self.nvs_storage
            .nvs_write_blob_encrypted("magic", &ENCRYPTION_MAGIC, &enc_key)?;

        Ok(())
    }

    fn attest(&mut self, challenge_msg_bytes: &[u8]) -> Result<AttestationResponseMsg, String> {
        let challenge_msg =
            rmp_serde::from_slice::<AuthenticateChallengeMsg>(&challenge_msg_bytes[1..])
                .map_err(|_| "Invalid AuthenticateChallenge message")?;
        if !challenge_msg.validate() {
            return Err("Invalid AuthenticateChallenge message".to_string());
        }

        let challenge_bytes_vec = BASE64_STANDARD
            .decode(challenge_msg.nonce_challenge.clone())
            .map_err(|_| "Invalid AuthenticateChallenge message")?;

        let challenge_bytes: [u8; NONCE_CHALLENGE_LEN] = challenge_bytes_vec
            .try_into()
            .map_err(|_| "Invalid AuthenticateChallenge message")?;

        match sign_challenge(&challenge_bytes, &mut self.nvs_storage) {
            Ok(sig) => {
                let signature_encoded = BASE64_STANDARD.encode(sig.to_vec());
                Ok(AttestationResponseMsg {
                    message: signature_encoded,
                })
            }
            Err(e) => Err(format!("Error signing challenge! {}", e)),
        }
    }

    pub fn derive_encryption_key(
        password: &str,
        salt: &[u8; SALT_LEN],
    ) -> Result<[u8; AES_KEY_LEN], String> {
        let params = Params::new(ARGON2_M_COST, ARGON2_T_COST, ARGON2_P_COST, Some(32))
            .map_err(|e| format!("Invalid Argon2 parameters: {e}"))?;
        let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

        let mut key = [0u8; AES_KEY_LEN];
        argon2
            .hash_password_into(password.as_bytes(), salt, &mut key)
            .map_err(|e| format!("Argon2id key derivation failed: {e}"))?;
        Ok(key)
    }

    fn display_code(&mut self, cmd_buf: &[u8; 512], read_bytes: usize) -> Result<String, String> {
        if self.time_set == false {
            return Err("System time has not been set!".to_string());
        }

        match rmp_serde::from_slice::<DisplayCodeMsg>(&cmd_buf[1..read_bytes]) {
            Ok(display_code_msg) => {
                let index = Credential::credential_name_to_index(
                    display_code_msg.domain_name.to_lowercase(),
                    &self.key,
                    &mut self.nvs_storage,
                )?;
                let mut cred = Credential::get_credential(index, &self.key, &mut self.nvs_storage)?;

                let totp_code = Credential::gen_totp(&cred)?;
                cred.totp_secret_decrypted.zeroize();
                Ok(totp_code)
            }
            Err(_e) => Err("Invalid display code message".to_string()),
        }
    }

    pub fn unlock_vault(
        &mut self,
        cmd_buf: &[u8; 512],
        read_bytes: usize,
        unlocked_led: &mut PinDriver<Gpio10, Output>,
    ) -> Result<(), String> {
        let unlock_msg = rmp_serde::from_slice::<UnlockMsg>(&cmd_buf[1..read_bytes])
            .map_err(|_| "Invalid Unlock message".to_string())?;

        if !unlock_msg.validate() {
            return Err("Invalid Unlock message".to_string());
        }

        // System time can only go forward within a defined delta when vault is unlocked
        let cur_ts = Utc::now().timestamp();

        // Check cooldown timer
        if cur_ts < self.auth_block_until {
            return Err(format!(
                "Too many login attempts, please wait {} seconds",
                LOGIN_COOLDOWN_SECS
            ));
        }

        // Reset rolling authentication window
        if cur_ts - self.auth_window_ts > LOGIN_COOLDOWN_WINDOW_SECS as i64 {
            self.auth_window_ts = cur_ts;
            self.auth_counter = 0;
        }

        // Check the rate limit
        self.auth_counter = self.auth_counter.saturating_add(1);
        if self.auth_counter > MAX_FAILED_AUTH_ATTEMPTS {
            self.auth_block_until = cur_ts + LOGIN_COOLDOWN_SECS as i64;

            return Err(format!(
                "Too many login attempts, please wait {} seconds",
                LOGIN_COOLDOWN_SECS
            ));
        }

        // Read the salt, toss error if it fails ("?"), then try and convert into slice with SALT_LEN and handle error if it fails
        let salt: [u8; SALT_LEN] = match self.nvs_storage.nvs_read_blob("salt")?.try_into() {
            Ok(v) => v,
            Err(_) => {
                return Err(
                    "Database is corrupted, salt is not a valid length. Please reset the database!"
                        .to_string(),
                );
            }
        };

        let key = Self::derive_encryption_key(unlock_msg.password.as_str(), &salt)?;

        // Test if the vault is unlocked
        let decrypted_magic = self
            .nvs_storage
            .nvs_read_blob_encrypted("magic", &key)
            .map_err(|_| {
                "Unable to decrypt value. Corrupted data or wrong password!".to_string()
            })?;

        // Use constant time compare for security, although it's not necessary maybe since GCM mode authenticates decrypted block
        if decrypted_magic.ct_ne(&ENCRYPTION_MAGIC).unwrap_u8() == 1 {
            return Err("Invalid password".to_string());
        }

        self.key = key;
        critical_section::with(|cs| VAULT_STATUS_UNLOCKED.borrow(cs).set(true));

        // Set board LED GPIO10 to on for unlocked
        unlocked_led.set_high().unwrap();

        // Reset auth counter
        self.auth_window_ts = 0;
        self.auth_counter = 0;
        self.auth_block_until = 0;

        Ok(())
    }

    /// Sets the system time counter
    ///
    /// # Overview
    ///
    /// Parses an incoming set time message with a timestamp. Sets system time ONLY if it is greater than the current time AND it's
    /// within an allowed delta `MAX_TIMESTAMP_SET_DELTA` of the current timestamp
    ///
    fn set_time(&mut self, cmd_buf: &[u8; 512], read_bytes: usize) -> Result<(), String> {
        let time_msg = rmp_serde::from_slice::<SetTimeMsg>(&cmd_buf[1..read_bytes])
            .map_err(|_| "Invalid SetTime message".to_string())?;

        if !time_msg.validate() {
            return Err("Invalid SetTime message".to_string());
        }

        let new_unix_timestamp = time_msg.unix_timestamp;

        if self.time_set {
            // Time has been set already, check if the new time is more than the max allowed delta
            let mut current_tv = sys::timeval {
                tv_sec: 0,
                tv_usec: 0,
            };
            let res: i32;
            unsafe {
                res = sys::gettimeofday(&mut current_tv, core::ptr::null_mut());
            }
            if res != 0 {
                return Err("Unable to set time of day!".to_string());
            }

            // Is the new timestamp LESS than the current one OR is the difference between the new and old one > the allowed delta?
            if new_unix_timestamp < current_tv.tv_sec as u64
                || (new_unix_timestamp - current_tv.tv_sec as u64) > MAX_TIMESTAMP_SET_DELTA
            {
                return Err("Invalid timestamp".to_string());
            }
        }

        let tv = sys::timeval {
            tv_sec: new_unix_timestamp as i64,
            tv_usec: 0,
        };
        let tz = sys::timezone {
            tz_minuteswest: 0,
            tz_dsttime: 0,
        };

        // Set the time
        let res: i32;
        unsafe {
            res = sys::settimeofday(&tv, &tz);
        }
        if res != 0 {
            Err("Unable to set time of day!".to_string())
        } else {
            self.time_set = true;
            Ok(())
        }
    }

    fn create_entry(&mut self, cmd_buf: &[u8; 512], read_bytes: usize) -> Result<(), String> {
        let create_msg = rmp_serde::from_slice::<CreateEntryMsg>(&cmd_buf[1..read_bytes])
            .map_err(|_| "Invalid CreateEntry message".to_string())?;

        // Check message fields to see if they're correct
        if create_msg.validate() {
            let mut cred = Credential::default();
            cred.in_use = true;
            cred.domain_name = create_msg.domain_name.clone().to_lowercase(); // Keep everything in lowercase
            cred.totp_secret_decrypted = Some(create_msg.totp_secret.clone());

            // Save the credential
            Credential::save_credential(&mut cred, &self.key, &mut self.nvs_storage)?;
            cred.totp_secret_decrypted.zeroize();
        } else {
            return Err("Invalid CreateEntryMsg message".to_string());
        }
        Ok(())
    }
    fn first_boot_hook(&mut self) -> Result<(), String> {
        // If we don't have a ED25519 private key setup, then this is the first boot
        match self.nvs_storage.nvs_read_blob(NVS_KEY_ED25519) {
            Ok(_) => {}
            Err(_) => {
                // Erase NVS partition
                self.nvs_storage
                    .format_nvs_partition(self.nvs_partition_handle.clone())?;
                // Setup ED25519 Key
                self.setup_ed25519()?;
            }
        }
        Ok(())
    }

    fn get_system_info(&mut self) -> Result<SystemInfoMsg, String> {
        let pubkey = get_ed25519_public_key_nvs(&mut self.nvs_storage)
            .map_err(|e| format!("Unable to get device public key. {}", e))?;

        // Get the factory programmed MAC from eFUSE
        let mut mac = [0u8; 8];
        let mac_ptr = mac.as_mut_ptr();
        unsafe {
            let res = esp_efuse_mac_get_default(mac_ptr);

            if res != ESP_OK {
                mac.fill(0);
            }
        }

        let mut info_msg = SystemInfoMsg {
            total_slots: MAX_CREDENTIALS,
            used_slots: 0,
            free_slots: 0,
            current_timestamp: Utc::now().timestamp() as u64,
            version_str: format!("TOTPVault Version {}", env!("CARGO_PKG_VERSION")),
            vault_unlocked: get_vault_unlock_status(),
            public_key: pubkey,
            hw_mac: format!(
                "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
            ),
        };

        if get_vault_unlock_status() {
            let num_used_creds =
                Credential::get_num_used_credentials(&self.key, &mut self.nvs_storage)
                    .map_err(|e| format!("Unable to enumerate stored credentials. {}", e))?;
            info_msg.used_slots = num_used_creds;
            info_msg.free_slots = MAX_CREDENTIALS - num_used_creds;
        }
        Ok(info_msg)
    }
}

fn uart_read_exact_until(
    uart: &uart::UartDriver,
    mut remaining: &mut [u8],
    deadline: Instant,
) -> Result<(), String> {
    while !remaining.is_empty() {
        if Instant::now() >= deadline {
            return Err("Timed out reading SSH signing request".to_string());
        }
        match uart.read(remaining, 10) {
            Ok(read) => remaining = &mut remaining[read..],
            Err(e) if e.code() == sys::ESP_ERR_TIMEOUT => {}
            Err(e) => return Err(format!("Error reading SSH signing request: {e}")),
        }
    }
    Ok(())
}

// Special read function to handle SSH authentication signing requests as the size is > than the standard 512b
fn read_signing_payload(uart: &uart::UartDriver, initial: &[u8]) -> Result<Vec<u8>, String> {
    let deadline = Instant::now() + Duration::from_secs(2);

    let mut header = [0; 2];
    let length_bytes_received = initial.len().min(header.len());
    header[..length_bytes_received].copy_from_slice(&initial[..length_bytes_received]);
    uart_read_exact_until(uart, &mut header[length_bytes_received..], deadline)?;

    let payload_len = usize::from(u16::from_le_bytes(header));
    let received = &initial[length_bytes_received..];
    if payload_len == 0 || payload_len > MAX_SSH_SIGN_PAYLOAD_LEN || received.len() > payload_len {
        return Err("Invalid SSH signing payload length".to_string());
    }

    let mut payload = vec![0; payload_len];
    payload[..received.len()].copy_from_slice(received);
    uart_read_exact_until(uart, &mut payload[received.len()..], deadline)?;
    Ok(payload)
}

pub fn send_message<T: Message + Serialize + Debug>(uart: &mut uart::UartDriver, msg: &T) {
    let mut payload = Vec::new();
    payload.push(msg.message_type_byte()); // Add the message type byte to the beginning

    // Add the remaining bytes into the buffer
    let m = msg.serialize(&mut Serializer::new(&mut payload));
    if m.is_err() {
        println!("Error serializing message: {}", m.unwrap_err());
    } else {
        // Prepend 2-byte little-endian length so the host can read exactly the right number of bytes
        let len = payload.len() as u16;
        let mut framed = Vec::with_capacity(2 + payload.len());
        framed.extend_from_slice(&len.to_le_bytes());
        framed.extend_from_slice(&payload);
        uart.write(&framed).unwrap();
    }
}

pub fn send_response_message(uart: &mut uart::UartDriver, msg: &str, error: bool) {
    let status_msg = StatusMsg {
        error,
        message: msg.to_string(),
    };
    send_message(uart, &status_msg);
}

fn get_vault_unlock_status() -> bool {
    critical_section::with(|cs| VAULT_STATUS_UNLOCKED.borrow(cs).get())
}

fn arm_auto_lock_timer(autolock_timer: &mut TimerDriver) -> () {
    autolock_timer
        .set_alarm(autolock_timer.tick_hz() * AUTO_VAULT_LOCK_SECONDS)
        .unwrap();
    autolock_timer.set_counter(0).unwrap();
    autolock_timer.enable_interrupt().unwrap();
    autolock_timer.enable_alarm(true).unwrap();
    autolock_timer.enable(true).unwrap();
}

fn disarm_auto_lock_timer(autolock_timer: &mut TimerDriver) -> () {
    autolock_timer.disable_interrupt().unwrap();
    autolock_timer.enable(false).unwrap();
    autolock_timer.enable_alarm(false).unwrap();
}

fn timer_callback_lock_vault() {
    critical_section::with(|cs| {
        let f = VAULT_STATUS_UNLOCKED.borrow(cs);
        f.set(false);
    });
}

fn main() {
    // It is necessary to call this function once, otherwise some patches to the runtime
    // implemented by esp-idf-sys might not link properly. See https://github.com/esp-rs/esp-idf-template/issues/71
    esp_idf_svc::sys::link_patches();
    esp_idf_svc::log::EspLogger::initialize_default();

    #[cfg(debug_assertions)]
    unsafe {
        std::env::set_var("RUST_BACKTRACE", "1");
    }

    // Enable HW RNG. We are not using RF, so we need to use the ADC to feed the RNG. https://docs.espressif.com/projects/esp-idf/en/stable/esp32/api-reference/system/random.html#_CPPv424bootloader_random_enablev
    unsafe {
        sys::bootloader_random_enable();
    }
    info!("Hardware RNG enabled");

    // TODO: remove
    if cfg!(test) {
        #[cfg(test)]
        ssh_keys::tests::run();
        return;
    }

    let nvs_partition: EspNvsPartition<NvsDefault> = EspDefaultNvsPartition::take().unwrap();
    let mut sys = System::new(nvs_partition.clone());
    sys.load_settings(); // Load settings on system initialization

    let peripherals = Peripherals::take().unwrap();

    let config = uart::config::Config::default()
        .baudrate(Hertz(115_200))
        .rx_fifo_size(MAX_SSH_SIGN_PAYLOAD_LEN + 3)
        .flow_control(uart::config::FlowControl::None);

    // Setup status LED and lock button
    let mut unlocked_led = PinDriver::output(peripherals.pins.gpio10).unwrap();
    unlocked_led.set_low().unwrap();
    let mut lock_button = PinDriver::input(peripherals.pins.gpio9).unwrap();
    lock_button.set_pull(Pull::Up).unwrap(); // Pull "BOOT" button up
    lock_button
        .set_interrupt_type(InterruptType::PosEdge)
        .unwrap();

    // Lock button handler
    unsafe {
        lock_button.subscribe(timer_callback_lock_vault).unwrap();
    }

    lock_button.enable_interrupt().unwrap();

    let timer_config = TimerConfig::new().auto_reload(false); // Auto-reload = false for one-shot timer
    let mut autolock_timer = TimerDriver::new(peripherals.timer00, &timer_config).unwrap();
    unsafe {
        autolock_timer.subscribe(timer_callback_lock_vault).unwrap();
    }

    if let Err(e) = sys.first_boot_hook() {
        error!("Critical error on first boot! {e}");
        sys.key.zeroize();
        restart();
    }

    // After this line, logging stops working as UART is taken over for host <-> dev communication
    let mut uart: uart::UartDriver = uart::UartDriver::new(
        peripherals.uart1,
        peripherals.pins.gpio21,
        peripherals.pins.gpio20,
        Option::<AnyIOPin>::None,
        Option::<AnyIOPin>::None,
        &config,
    )
    .expect("Error initializing UART Driver");

    // Needed because signing messages use a non-standard size (not 512b), so if there's an error
    // during SSH authentication signing, we need to drain the UART buffer and not interpret the
    // remaining message bytes as a valid command message
    let mut signing_frame_error: Option<String> = None;
    loop {
        std::thread::sleep(std::time::Duration::from_millis(100));

        // Update vault locked LED
        match get_vault_unlock_status() {
            true => unlocked_led.set_high().unwrap(),
            false => {
                unlocked_led.set_low().unwrap();
                sys.key.zeroize(); // Also zeroize out the key. Handles situation when vault is locked via interrupt
            }
        }

        let mut buf: [u8; 512] = [0; 512];
        let read = uart.read(&mut buf, 10);
        if let Some(error) = &signing_frame_error {
            // Discard bytes from the failed signing frame until the UART goes idle.
            let uart_idle = match read {
                Ok(bytes_read) => bytes_read == 0,
                Err(err) => err.code() == sys::ESP_ERR_TIMEOUT,
            };
            if uart_idle {
                send_response_message(&mut uart, error, true);
                signing_frame_error = None;
            }
            continue;
        }

        if let Ok(num_bytes_read) = read {
            if num_bytes_read > 0 {
                let command = buf[0];

                // Commands without a payload can be sent as a single byte.
                let min_required_len = match command {
                    CMD_LOCK_VAULT | CMD_DEV_INFO | CMD_LIST | CMD_GET_SETTINGS
                    | CMD_SSH_KEY_LIST | CMD_SSH_KEY_SIGN => 1,
                    _ => 2,
                };
                if num_bytes_read < min_required_len {
                    send_response_message(&mut uart, "Invalid command length", true);
                    continue;
                }

                match command {
                    CMD_SET_TIME => {
                        if get_vault_unlock_status() == false {
                            send_response_message(&mut uart, "Vault Locked!", true)
                        } else {
                            match sys.set_time(&buf, num_bytes_read) {
                                Ok(_) => send_response_message(&mut uart, SUCCESS_MSG, false),
                                Err(e) => send_response_message(&mut uart, e.as_str(), true),
                            }
                        }
                    }
                    CMD_CREATE => {
                        if get_vault_unlock_status() == false {
                            send_response_message(&mut uart, "Vault Locked!", true)
                        } else {
                            match sys.create_entry(&buf, num_bytes_read) {
                                Ok(_) => send_response_message(&mut uart, SUCCESS_MSG, false),
                                Err(e) => send_response_message(&mut uart, e.as_str(), true),
                            }
                        }
                    }
                    CMD_LIST => {
                        if get_vault_unlock_status() == false {
                            send_response_message(&mut uart, "Vault Locked!", true)
                        } else {
                            match Credential::list_credentials(&sys.key, &mut sys.nvs_storage) {
                                Ok(creds) => {
                                    // Transform them into CredentialListMsg
                                    let creds_vec = creds
                                        .iter()
                                        .map(|cred| CredentialInfo {
                                            domain_name: cred.domain_name.clone(),
                                            slot_id: cred.slot_id,
                                        })
                                        .collect();
                                    let cred_list_msg = CredentialListMsg {
                                        credentials: creds_vec,
                                    };
                                    send_message(&mut uart, &cred_list_msg);
                                }
                                Err(e) => send_response_message(&mut uart, e.as_str(), true),
                            }
                        }
                    }
                    CMD_DELETE => {
                        if get_vault_unlock_status() == false {
                            send_response_message(&mut uart, "Vault Locked!", true)
                        } else {
                            if let Ok(del_msg) =
                                rmp_serde::from_slice::<DeleteEntryMsg>(&buf[1..num_bytes_read])
                            {
                                if del_msg.validate() {
                                    match Credential::delete_credential_by_name(
                                        del_msg.domain_name.to_lowercase(),
                                        &sys.key,
                                        &mut sys.nvs_storage,
                                    ) {
                                        Ok(_) => {
                                            send_response_message(&mut uart, SUCCESS_MSG, false)
                                        }
                                        Err(e) => send_response_message(
                                            &mut uart,
                                            format!("Error deleting credential: {}", e).as_str(),
                                            true,
                                        ),
                                    }
                                } else {
                                    send_response_message(
                                        &mut uart,
                                        "Invalid DeleteMsg message",
                                        true,
                                    );
                                }
                            } else {
                                send_response_message(&mut uart, "Invalid DeleteMsg message", true);
                            }
                        }
                    }
                    CMD_DISPLAY_CODE => {
                        if get_vault_unlock_status() == false {
                            send_response_message(&mut uart, "Vault Locked!", true)
                        } else {
                            match sys.display_code(&buf, num_bytes_read) {
                                Ok(totp_code) => {
                                    let totp_code_msg = TOTPCodeMsg {
                                        totp_code: totp_code,
                                        system_timestamp: Utc::now().timestamp() as u64,
                                    };
                                    send_message(&mut uart, &totp_code_msg);
                                }
                                Err(e) => send_response_message(
                                    &mut uart,
                                    format!("Error generating TOTP code: {}", e).as_str(),
                                    true,
                                ),
                            }
                        }
                    }
                    CMD_DEV_INFO => match sys.get_system_info() {
                        Ok(sys_info) => send_message(&mut uart, &sys_info),
                        Err(e) => send_response_message(&mut uart, e.as_str(), true),
                    },
                    CMD_UNLOCK_VAULT => {
                        match sys.unlock_vault(&buf, num_bytes_read, &mut unlocked_led) {
                            Ok(_) => {
                                // Check if we have auto-lock enabled, if yes load and fire the lock timer
                                if let Ok(auto_lock_setting) =
                                    sys.nvs_storage.nvs_read_setting(SETTING_AUTOLOCK)
                                {
                                    if auto_lock_setting == AUTOLOCK_ON {
                                        arm_auto_lock_timer(&mut autolock_timer);
                                    }
                                }
                                send_response_message(&mut uart, SUCCESS_MSG, false)
                            }
                            Err(e) => {
                                #[cfg(debug_assertions)]
                                send_response_message(&mut uart, e.as_str(), true); // Send verbose reason if it's a debug build, otherwise strip this out
                                #[cfg(not(debug_assertions))]
                                send_response_message(&mut uart, "Incorrect password", true);
                            }
                        };
                    }
                    CMD_INIT_VAULT => match sys.init_vault(&buf, num_bytes_read) {
                        Ok(_) => send_response_message(&mut uart, SUCCESS_MSG, false),
                        Err(e) => send_response_message(&mut uart, e.as_str(), true),
                    },
                    CMD_ATTEST => {
                        // Generate pub/priv keypair during vault init or first boot
                        // Respond to a challenge and authenticate the HW to avoid evil maid attacks
                        match sys.attest(&buf[..num_bytes_read]) {
                            Ok(attestation_response_msg) => {
                                send_message(&mut uart, &attestation_response_msg)
                            }
                            Err(e) => send_response_message(&mut uart, e.as_str(), true),
                        }
                    }
                    CMD_LOCK_VAULT => {
                        critical_section::with(|cs| VAULT_STATUS_UNLOCKED.borrow(cs).set(false));
                        sys.key.zeroize();
                        unlocked_led.set_low().unwrap();
                        send_response_message(&mut uart, SUCCESS_MSG, false);
                    }
                    CMD_GET_SETTINGS => {
                        let response_msg = sys.get_all_settings();
                        send_message(&mut uart, &response_msg);
                    }
                    CMD_SET_SETTINGS => {
                        if get_vault_unlock_status() == false {
                            send_response_message(&mut uart, "Vault Locked!", true);
                        } else {
                            match rmp_serde::from_slice::<SetSettingMsg>(&buf[1..num_bytes_read]) {
                                Ok(set_msg) => match sys.set_setting(&set_msg) {
                                    Ok(prev_setting_val) => {
                                        // Set the auto-lock timer if the setting just got toggled
                                        if set_msg.key == SETTING_AUTOLOCK {
                                            if prev_setting_val == AUTOLOCK_ON
                                                && set_msg.value == AUTOLOCK_OFF
                                            {
                                                // Autolock turned OFF
                                                disarm_auto_lock_timer(&mut autolock_timer);
                                            } else if prev_setting_val == AUTOLOCK_OFF
                                                && set_msg.value == AUTOLOCK_ON
                                            {
                                                // Autolock turned ON
                                                arm_auto_lock_timer(&mut autolock_timer);
                                            }
                                        }
                                        send_response_message(&mut uart, SUCCESS_MSG, false);
                                    }
                                    Err(e) => send_response_message(&mut uart, e.as_str(), true),
                                },
                                Err(_e) => send_response_message(
                                    &mut uart,
                                    "Invalid SetSetting message",
                                    true,
                                ),
                            }
                        }
                    }
                    CMD_SSH_KEY_LIST => match sys.list_ssh_keys() {
                        Ok(message) => send_message(&mut uart, &message),
                        Err(error) => send_response_message(&mut uart, &error, true),
                    },
                    CMD_SSH_KEY_GENERATE => match sys.generate_ssh_key(&buf[1..num_bytes_read]) {
                        Ok(()) => send_response_message(&mut uart, SUCCESS_MSG, false),
                        Err(err) => send_response_message(&mut uart, &err, true),
                    },
                    CMD_SSH_KEY_DELETE => match sys.delete_ssh_key(&buf[1..num_bytes_read]) {
                        Ok(()) => send_response_message(&mut uart, SUCCESS_MSG, false),
                        Err(err) => send_response_message(&mut uart, &err, true),
                    },
                    CMD_SSH_KEY_SIGN => {
                        match read_signing_payload(&uart, &buf[1..num_bytes_read]) {
                            Ok(payload) => match sys.sign_ssh_key(&payload) {
                                Ok(message) => send_message(&mut uart, &message),
                                Err(err) => send_response_message(&mut uart, &err, true),
                            },
                            Err(err) => signing_frame_error = Some(err),
                        }
                    }
                    _ => {
                        send_response_message(
                            &mut uart,
                            format!("Unknown command: {:#02x}", command).as_str(),
                            true,
                        );
                    }
                }
            }
        }
    }
}
