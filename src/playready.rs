use std::collections::HashSet;

use napi::bindgen_prelude::*;
use napi_derive::napi;
use playready::{Cdm, Device, Pssh, pssh::WrmHeader, revocation_list::RevocationListInfos};

use crate::error::{generic, invalid_arg};
use crate::widevine::ContentKey;

#[napi(object)]
pub struct PlayReadyRevocationListInfo {
  pub list_id: String,
  pub version: u32,
}

#[napi]
pub struct PlayReadyDevice {
  inner: Device,
}

#[napi]
impl PlayReadyDevice {
  #[napi(factory)]
  pub fn from_prd(data: Uint8Array) -> Result<Self> {
    let bytes = data.as_ref();
    if bytes.is_empty() {
      return Err(invalid_arg(
        "INVALID_PRD",
        "PlayReady device (.prd) data is empty; provide a valid local .prd file",
      ));
    }
    let device = Device::from_bytes(bytes).map_err(|e| invalid_arg("INVALID_PRD", e))?;
    Ok(Self { inner: device })
  }

  #[napi(factory)]
  pub fn from_prd_file(path: String) -> Result<Self> {
    let trimmed = path.trim();
    if trimmed.is_empty() {
      return Err(invalid_arg(
        "INVALID_PRD",
        "PlayReady device (.prd) path is empty; provide a valid local .prd file",
      ));
    }
    let bytes = std::fs::read(trimmed).map_err(|e| generic("PRD_READ_FAILED", e))?;
    if bytes.is_empty() {
      return Err(invalid_arg(
        "INVALID_PRD",
        "PlayReady device (.prd) file is empty; provide a valid local .prd file",
      ));
    }
    let device = Device::from_bytes(&bytes).map_err(|e| invalid_arg("INVALID_PRD", e))?;
    Ok(Self { inner: device })
  }

  #[napi(factory)]
  pub fn provision_from_files(group_cert_path: String, group_key_path: String) -> Result<Self> {
    let device = Device::provision_from_files(group_cert_path.trim(), group_key_path.trim())
      .map_err(|e| generic("PRD_PROVISION_FAILED", e))?;
    Ok(Self { inner: device })
  }

  #[napi]
  pub fn reprovision(&self) -> Result<Self> {
    let device = self
      .inner
      .clone()
      .reprovision()
      .map_err(|e| generic("PRD_REPROVISION_FAILED", e))?;
    Ok(Self { inner: device })
  }

  #[napi]
  pub fn to_prd(&self) -> Result<Uint8Array> {
    let tmp = std::env::temp_dir().join(format!(
      "drm_prd_{}_{}.prd",
      std::process::id(),
      std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0)
    ));
    self
      .inner
      .write_to_file(&tmp)
      .map_err(|e| generic("PRD_SERIALIZE_FAILED", e))?;
    let bytes = std::fs::read(&tmp);
    let _ = std::fs::remove_file(&tmp);
    let bytes = bytes.map_err(|e| generic("PRD_SERIALIZE_FAILED", e))?;
    Ok(Uint8Array::new(bytes))
  }

  #[napi]
  pub fn to_prd_file(&self, path: String) -> Result<()> {
    let trimmed = path.trim();
    if trimmed.is_empty() {
      return Err(invalid_arg("INVALID_PRD", "Output .prd path is empty"));
    }
    self
      .inner
      .write_to_file(trimmed)
      .map_err(|e| generic("PRD_WRITE_FAILED", e))
  }

  #[napi]
  pub fn name(&self) -> Result<String> {
    self.inner.name().map_err(|e| generic("PRD_ERROR", e))
  }

  #[napi]
  pub fn security_level(&self) -> Result<u32> {
    self
      .inner
      .security_level()
      .map_err(|e| generic("PRD_ERROR", e))
  }

  #[napi]
  pub fn verify(&self) -> bool {
    self.inner.verify().is_ok()
  }
}

#[napi]
pub fn extract_playready_wrm_headers(pssh_base64: String) -> Result<Vec<String>> {
  let compact: String = pssh_base64.chars().filter(|c| !c.is_whitespace()).collect();
  let pssh = Pssh::from_b64(compact.as_bytes()).map_err(|e| invalid_arg("INVALID_PSSH", e))?;
  let headers: Vec<String> = pssh.wrm_headers().into_iter().map(String::from).collect();
  if headers.is_empty() {
    return Err(invalid_arg(
      "INVALID_PSSH",
      "PlayReady PSSH contains no WRM headers",
    ));
  }
  Ok(headers)
}

#[napi]
pub struct PlayReadyCdm {
  inner: Cdm,
}

#[napi]
impl PlayReadyCdm {
  #[napi(constructor)]
  pub fn new(device: &PlayReadyDevice) -> Self {
    Self {
      inner: Cdm::from_device(device.inner.clone()),
    }
  }

  #[napi(factory)]
  pub fn with_initial_revocation_lists(
    device: &PlayReadyDevice,
    infos: Option<Vec<PlayReadyRevocationListInfo>>,
  ) -> Result<Self> {
    let rev_infos = match infos {
      None => RevocationListInfos::initial(),
      Some(list) => {
        // playready::RevocationListInfos has no public Vec constructor, so encode PRL\x01 header + items.
        let mut buf = Vec::with_capacity(8 + list.len() * 20);
        buf.extend_from_slice(b"PRL\x01");
        buf.extend_from_slice(&(list.len() as u32).to_be_bytes());
        for item in list {
          let bytes = hex::decode(item.list_id.trim().replace('-', ""))
            .map_err(|e| invalid_arg("INVALID_REVOCATION_LIST", e))?;
          let id: [u8; 16] = bytes.try_into().map_err(|v: Vec<u8>| {
            invalid_arg(
              "INVALID_REVOCATION_LIST",
              format!("Revocation listId must be 16 bytes, got {}", v.len()),
            )
          })?;
          buf.extend_from_slice(&id);
          buf.extend_from_slice(&item.version.to_be_bytes());
        }
        RevocationListInfos::from_bytes(&buf)
          .map_err(|e| invalid_arg("INVALID_REVOCATION_LIST", e))?
      }
    };
    Ok(Self {
      inner: Cdm::from_device(device.inner.clone()).with_initial_revocation_list_infos(rev_infos),
    })
  }

  #[napi]
  pub fn get_revocation_list_infos(&self) -> Option<Vec<PlayReadyRevocationListInfo>> {
    self.inner.get_current_revocation_list_infos().map(|infos| {
      infos
        .iter()
        .map(|info| PlayReadyRevocationListInfo {
          list_id: hex::encode(info.list_id()),
          version: info.version(),
        })
        .collect()
    })
  }

  #[napi]
  pub fn get_license_challenge(
    &self,
    wrm_header: String,
    custom_data: Option<String>,
  ) -> Result<String> {
    let header =
      WrmHeader::try_from(wrm_header).map_err(|e| invalid_arg("INVALID_WRM_HEADER", e))?;
    self
      .inner
      .get_license_challenge(header, custom_data)
      .map_err(|e| generic("PR_CHALLENGE_FAILED", e))
  }

  #[napi]
  pub fn get_keys(&self, response: String) -> Result<Vec<ContentKey>> {
    let keys = self
      .inner
      .get_keys_from_challenge_response(&response)
      .map_err(|e| generic("PR_LICENSE_PARSE_FAILED", e))?;

    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for (kid, ck) in keys {
      let kid_hex = hex::encode(kid.as_ref());
      let key_hex = hex::encode(ck.as_ref());
      if seen.insert((kid_hex.clone(), key_hex.clone())) {
        out.push(ContentKey {
          kid: kid_hex,
          key: key_hex,
        });
      }
    }
    Ok(out)
  }
}
