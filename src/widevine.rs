use std::collections::{HashMap, HashSet};
use std::io::Cursor;

use napi::bindgen_prelude::*;
use napi_derive::napi;
use widevine::{Cdm, CdmLicenseRequest, Device, KeySet, KeyType, LicenseType, Pssh};

use crate::error::{generic, invalid_arg};

#[napi(object)]
pub struct ContentKey {
  pub kid: String,
  pub key: String,
}

#[napi(object)]
pub struct WidevineKeyInfo {
  pub key_type: String,
  pub kid: String,
  pub key: String,
}

#[napi(object)]
pub struct WidevineCapabilities {
  pub client_token: bool,
  pub session_token: bool,
  pub video_resolution_constraints: bool,
  pub max_hdcp_version: String,
  pub oem_crypto_api_version: Option<u32>,
  pub anti_rollback_usage_table: bool,
  pub srm_version: Option<u32>,
  pub can_update_srm: bool,
  pub supported_certificate_key_type: Vec<String>,
  pub analog_output_capabilities: String,
  pub can_disable_analog_output: bool,
  pub resource_rating_tier: Option<u32>,
}

#[napi(object)]
pub struct WidevineDeviceMetadata {
  pub device_type: String,
  pub security_level: String,
  pub client_info: HashMap<String, String>,
  pub capabilities: WidevineCapabilities,
}

#[napi]
pub struct WidevineDevice {
  inner: Device,
}

#[napi]
impl WidevineDevice {
  #[napi(factory)]
  pub fn from_wvd(data: Uint8Array) -> Result<Self> {
    let bytes = data.as_ref();
    if bytes.is_empty() {
      return Err(invalid_arg(
        "INVALID_WVD",
        "Widevine device (.wvd) data is empty; provide a valid local .wvd file",
      ));
    }
    let device = Device::read_wvd(Cursor::new(bytes)).map_err(|e| invalid_arg("INVALID_WVD", e))?;
    Ok(Self { inner: device })
  }

  #[napi(factory)]
  pub fn from_wvd_file(path: String) -> Result<Self> {
    let trimmed = path.trim();
    if trimmed.is_empty() {
      return Err(invalid_arg(
        "INVALID_WVD",
        "Widevine device (.wvd) path is empty; provide a valid local .wvd file",
      ));
    }
    let bytes = std::fs::read(trimmed).map_err(|e| generic("WVD_READ_FAILED", e))?;
    if bytes.is_empty() {
      return Err(invalid_arg(
        "INVALID_WVD",
        "Widevine device (.wvd) file is empty; provide a valid local .wvd file",
      ));
    }
    let device =
      Device::read_wvd(Cursor::new(&bytes)).map_err(|e| invalid_arg("INVALID_WVD", e))?;
    Ok(Self { inner: device })
  }

  #[napi]
  pub fn to_wvd(&self) -> Result<Uint8Array> {
    let mut buf = Vec::new();
    self
      .inner
      .write_wvd(&mut buf)
      .map_err(|e| generic("WVD_SERIALIZE_FAILED", e))?;
    Ok(Uint8Array::new(buf))
  }

  #[napi(getter)]
  pub fn device_type(&self) -> String {
    format!("{:?}", self.inner.device_type())
  }

  #[napi(getter)]
  pub fn security_level(&self) -> String {
    format!("{:?}", self.inner.security_level())
  }

  #[napi]
  pub fn metadata(&self) -> WidevineDeviceMetadata {
    let md = self.inner.metadata();
    WidevineDeviceMetadata {
      device_type: format!("{:?}", md.wvd.device_type),
      security_level: format!("{:?}", md.wvd.security_level),
      client_info: md.client_info.into_iter().collect(),
      capabilities: WidevineCapabilities {
        client_token: md.capabilities.client_token,
        session_token: md.capabilities.session_token,
        video_resolution_constraints: md.capabilities.video_resolution_constraints,
        max_hdcp_version: format!("{:?}", md.capabilities.max_hdcp_version),
        oem_crypto_api_version: md.capabilities.oem_crypto_api_version,
        anti_rollback_usage_table: md.capabilities.anti_rollback_usage_table,
        srm_version: md.capabilities.srm_version,
        can_update_srm: md.capabilities.can_update_srm,
        supported_certificate_key_type: md
          .capabilities
          .supported_certificate_key_type
          .into_iter()
          .map(|t| format!("{t:?}"))
          .collect(),
        analog_output_capabilities: format!("{:?}", md.capabilities.analog_output_capabilities),
        can_disable_analog_output: md.capabilities.can_disable_analog_output,
        resource_rating_tier: md.capabilities.resource_rating_tier,
      },
    }
  }
}

#[napi]
pub struct WidevineCdm {
  inner: Cdm,
}

#[napi]
impl WidevineCdm {
  #[napi(constructor)]
  pub fn new(device: &WidevineDevice) -> Self {
    Self {
      inner: Cdm::new(device.inner.clone()),
    }
  }

  #[napi]
  pub fn create_license_request(
    &self,
    pssh_base64: String,
    license_type: Option<String>,
    #[napi(ts_arg_type = "'common' | 'staging' | Uint8Array")] service_certificate: Option<
      Either<String, Uint8Array>,
    >,
  ) -> Result<WidevineLicenseRequest> {
    let compact: String = pssh_base64.chars().filter(|c| !c.is_whitespace()).collect();
    let pssh = Pssh::from_b64(&compact).map_err(|e| invalid_arg("INVALID_PSSH", e))?;
    let lt = match license_type.as_deref().unwrap_or("streaming") {
      "streaming" => LicenseType::STREAMING,
      "offline" => LicenseType::OFFLINE,
      "automatic" => LicenseType::AUTOMATIC,
      other => return Err(invalid_arg("INVALID_LICENSE_TYPE", other)),
    };

    let mut session = self.inner.open();
    if let Some(cert) = service_certificate {
      session = match cert {
        Either::A(preset) => match preset.as_str() {
          "common" => session.set_service_certificate_common(),
          "staging" => session.set_service_certificate_staging(),
          other => {
            return Err(invalid_arg(
              "INVALID_SERVICE_CERTIFICATE",
              format!(
                "Unknown service certificate preset '{other}'; expected 'common' or 'staging'"
              ),
            ));
          }
        },
        Either::B(bytes) => session
          .set_service_certificate(bytes.as_ref())
          .map_err(|e| invalid_arg("INVALID_SERVICE_CERTIFICATE", e))?,
      };
    }

    let request = session
      .get_license_request(pssh, lt)
      .map_err(|e| generic("WV_CHALLENGE_FAILED", e))?;

    Ok(WidevineLicenseRequest { inner: request })
  }
}

#[napi]
pub struct WidevineLicenseRequest {
  inner: CdmLicenseRequest,
}

#[napi]
impl WidevineLicenseRequest {
  #[napi]
  pub fn challenge(&self) -> Result<Uint8Array> {
    let bytes = self
      .inner
      .challenge()
      .map_err(|e| generic("WV_CHALLENGE_FAILED", e))?;
    Ok(Uint8Array::new(bytes))
  }

  #[napi]
  pub fn get_content_key(
    &self,
    license_response: Uint8Array,
    kid_hex: String,
  ) -> Result<ContentKey> {
    let kid =
      hex::decode(kid_hex.trim().replace('-', "")).map_err(|e| invalid_arg("INVALID_KID", e))?;
    if kid.len() != 16 {
      return Err(invalid_arg(
        "INVALID_KID",
        "KID must be 16 bytes (32 hex chars)",
      ));
    }

    let keys = self
      .inner
      .get_keys(license_response.as_ref())
      .map_err(|e| generic("WV_LICENSE_PARSE_FAILED", e))?;
    let key = keys
      .content_key(&kid)
      .map_err(|e| generic("WV_KEY_NOT_FOUND", e))?;

    Ok(ContentKey {
      kid: hex::encode(key.kid),
      key: hex::encode(&key.key),
    })
  }

  #[napi]
  pub fn get_content_keys(&self, license_response: Uint8Array) -> Result<Vec<ContentKey>> {
    let keys = self
      .inner
      .get_keys(license_response.as_ref())
      .map_err(|e| generic("WV_LICENSE_PARSE_FAILED", e))?;

    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for k in keys.of_type(KeyType::CONTENT) {
      let kid = hex::encode(k.kid);
      let key = hex::encode(&k.key);
      if seen.insert((kid.clone(), key.clone())) {
        out.push(ContentKey { kid, key });
      }
    }
    Ok(out)
  }

  #[napi]
  pub fn get_all_keys(&self, license_response: Uint8Array) -> Result<Vec<WidevineKeyInfo>> {
    let keys = self
      .inner
      .get_keys(license_response.as_ref())
      .map_err(|e| generic("WV_LICENSE_PARSE_FAILED", e))?;

    Ok(collect_all_keys(&keys))
  }
}

fn collect_all_keys(keys: &KeySet) -> Vec<WidevineKeyInfo> {
  let types = [
    (KeyType::SIGNING, "SIGNING"),
    (KeyType::CONTENT, "CONTENT"),
    (KeyType::KEY_CONTROL, "KEY_CONTROL"),
    (KeyType::OPERATOR_SESSION, "OPERATOR_SESSION"),
    (KeyType::ENTITLEMENT, "ENTITLEMENT"),
    (KeyType::OEM_CONTENT, "OEM_CONTENT"),
  ];

  let mut out = Vec::new();
  for (typ, name) in types {
    for k in keys.of_type(typ) {
      out.push(WidevineKeyInfo {
        key_type: name.to_string(),
        kid: hex::encode(k.kid),
        key: hex::encode(&k.key),
      });
    }
  }
  out
}
