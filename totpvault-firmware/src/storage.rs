use esp_idf_svc::nvs::{EspNvs, EspNvsPartition, NvsDefault};
use esp_idf_sys::{ESP_OK, nvs_flash_erase, nvs_flash_init};

use log::debug;
use totpvault_lib::MAX_SETTING_KEY_LEN;

use crate::crypto::{AES_IV_LEN, AES_KEY_LEN, decrypt_block, encrypt_block};

const NVS_VAULT_NAMESPACE: &str = if cfg!(test) { "vault_test" } else { "vault" };
const NVS_SETTINGS_NAMESPACE: &str = "settings";

pub struct Storage {
    settings_nvs_h: EspNvs<NvsDefault>,
    vault_nvs_h: EspNvs<NvsDefault>,
}

impl Storage {
    pub fn new(nvs_partition: EspNvsPartition<NvsDefault>) -> Result<Self, String> {
        let vault = EspNvs::new(nvs_partition.clone(), NVS_VAULT_NAMESPACE, true)
            .map_err(|e| e.to_string())?;
        let settings = EspNvs::new(nvs_partition.clone(), NVS_SETTINGS_NAMESPACE, true)
            .map_err(|e| e.to_string())?;
        Ok(Self {
            settings_nvs_h: settings,
            vault_nvs_h: vault,
        })
    }
    pub fn format_nvs_partition(
        &mut self,
        nvs_partition: EspNvsPartition<NvsDefault>,
    ) -> Result<(), String> {
        unsafe {
            let mut e = nvs_flash_erase();
            if e != ESP_OK {
                return Err(format!(
                    "Unable to format default NVS partition! Error = {}",
                    e
                ));
            }
            e = nvs_flash_init();
            if e != ESP_OK {
                return Err(format!(
                    "Unable to initialize default NVS partition! Error = {}",
                    e
                ));
            }
        }

        // Refresh NVS handles since they're invalid after wiping the NVS
        self.vault_nvs_h = EspNvs::new(nvs_partition.clone(), NVS_VAULT_NAMESPACE, true)
            .map_err(|e| e.to_string())?;
        self.settings_nvs_h =
            EspNvs::new(nvs_partition, NVS_SETTINGS_NAMESPACE, true).map_err(|e| e.to_string())?;

        Ok(())
    }

    pub fn nvs_write_blob(&mut self, key: &str, val: &[u8]) -> Result<(), String> {
        match self.vault_nvs_h.set_blob(key, val) {
            Ok(_) => Ok(()),
            Err(e) => Err(format!("Unable to set blob {}. ESP error = {}", key, e)),
        }
    }

    pub fn nvs_write_setting(&mut self, key: &str, val: &str) -> Result<(), String> {
        debug!("Writing setting: {} = {}", key, val);
        match self.settings_nvs_h.set_str(key, val) {
            Ok(_) => Ok(()),
            Err(e) => Err(format!("Unable to set setting {}. ESP error = {}", key, e)),
        }
    }

    pub fn nvs_write_blob_encrypted(
        &mut self,
        key: &str,
        val: &[u8],
        encryption_key: &[u8; AES_KEY_LEN],
    ) -> Result<(), String> {
        match encrypt_block(val, encryption_key) {
            Ok((cipher_text, iv)) => {
                // Store data as IV + ciphertext
                let mut buf = iv.to_vec();
                buf.extend(cipher_text);

                match self.vault_nvs_h.set_blob(key, &buf) {
                    Ok(_) => return Ok(()),
                    Err(e) => return Err(format!("Unable to set blob {}. ESP error = {}", key, e)),
                };
            }
            Err(e) => {
                return Err(format!(
                    "Unable to encrypt blob {}. Encryption error = {}",
                    key, e
                ));
            }
        }
    }

    pub fn nvs_read_blob(&mut self, key: &str) -> Result<Vec<u8>, String> {
        let mut buf = [0_u8; 512];

        let nvs_read_result = self.vault_nvs_h.get_blob(key, &mut buf).map_err(|e| {
            format!(
                "Unable to get blob {}. Database corrupted(?) please reset it. Error = {}",
                key, e
            )
        })?;
        if let Some(val) = nvs_read_result {
            Ok(val.to_vec())
        } else {
            Err("Unable to read blob. Database corrupted(?) please reset it.".to_string())
        }
    }

    pub fn nvs_read_setting(&mut self, key: &str) -> Result<String, String> {
        debug!("Reading setting: {}", key);
        let mut buf = [0_u8; MAX_SETTING_KEY_LEN + 1]; // Max setting value length (e.g., "yes", "no", etc.)
        match self.settings_nvs_h.get_str(key, &mut buf) {
            Ok(Some(val)) => Ok(val.to_string()),
            Ok(None) => Err(format!("Setting '{}' not found.", key)),
            Err(e) => Err(format!("Error reading setting '{}': {}", key, e)),
        }
    }

    pub fn nvs_read_blob_encrypted(
        &mut self,
        key: &str,
        encryption_key: &[u8; AES_KEY_LEN],
    ) -> Result<Vec<u8>, String> {
        self.nvs_read_optional_blob_encrypted(key, encryption_key)?
            .ok_or_else(|| format!("NVS entry {key} not found"))
    }

    pub fn nvs_read_optional_blob_encrypted(
        &mut self,
        key: &str,
        encryption_key: &[u8; AES_KEY_LEN],
    ) -> Result<Option<Vec<u8>>, String> {
        let mut buf = [0_u8; 512]; // Note: Max expected size of encrypted blob

        let nvs_read_result = self.vault_nvs_h.get_blob(key, &mut buf).map_err(|e| {
            format!(
                "Unable to get blob {}. Database corrupted(?) please reset it. Error = {}",
                key, e
            )
        })?;
        if let Some(val) = nvs_read_result {
            if val.len() < AES_IV_LEN + 1 {
                return Err("Error decrypting blob! Invalid length".to_string());
            }

            // Separate IV from ciphertext
            let iv = &val[0..AES_IV_LEN];
            let ciphertext = &val[AES_IV_LEN..];

            let plaintext = match decrypt_block(ciphertext, encryption_key, iv) {
                Ok(v) => v,
                Err(e) => {
                    return Err(format!("Error decrypting blob! {}", e));
                }
            };

            Ok(Some(plaintext))
        } else {
            Ok(None)
        }
    }
}
