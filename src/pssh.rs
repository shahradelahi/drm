use std::collections::HashSet;

use napi::bindgen_prelude::*;
use napi_derive::napi;
use pssh_box::{
  DRMKeyId, PLAYREADY_SYSTEM_ID, PsshBox as InnerPsshBox, PsshData, ToBytes, WIDEVINE_SYSTEM_ID,
  find_boxes_buffer, from_base64, from_hex, widevine::widevine_pssh_data::ProtectionScheme,
};

use crate::error::invalid_arg;

#[napi(object)]
pub struct PsshInfo {
  pub system_id: String,
  pub system_name: String,
  pub version: u8,
  pub key_ids: Vec<String>,
  pub raw: Uint8Array,
}

fn system_name(pssh: &InnerPsshBox) -> &'static str {
  if pssh.system_id == WIDEVINE_SYSTEM_ID {
    "widevine"
  } else if pssh.system_id == PLAYREADY_SYSTEM_ID {
    "playready"
  } else {
    match pssh.pssh_data {
      PsshData::Widevine(_) => "widevine",
      PsshData::PlayReady(_) => "playready",
      PsshData::CommonEnc(_) => "common",
      PsshData::Irdeto(_) => "irdeto",
      PsshData::Marlin(_) => "marlin",
      PsshData::Nagra(_) => "nagra",
      PsshData::WisePlay(_) => "wiseplay",
      PsshData::ChinaDrm(_) => "chinadrm",
      PsshData::FairPlay(_) => "fairplay",
      PsshData::Mobi(_) => "mobi",
      _ => "other",
    }
  }
}

fn map_pssh(pssh: InnerPsshBox) -> PsshInfo {
  let name = system_name(&pssh).to_string();
  let system_id = hex::encode(pssh.system_id.to_bytes());
  let mut key_ids: Vec<String> = pssh
    .key_ids
    .iter()
    .map(|k| hex::encode(k.to_bytes()))
    .collect();

  // Widevine v0 PSSH boxes store key IDs inside the protobuf payload rather than the box header
  if key_ids.is_empty()
    && let PsshData::Widevine(ref wv) = pssh.pssh_data
  {
    for kid in &wv.key_id {
      key_ids.push(hex::encode(kid));
    }
  }

  let raw = pssh.to_bytes();
  PsshInfo {
    system_id,
    system_name: name,
    version: pssh.version,
    key_ids,
    raw: Uint8Array::new(raw),
  }
}

fn dedup_pssh_boxes(boxes: impl IntoIterator<Item = InnerPsshBox>) -> Vec<PsshInfo> {
  let mut seen = HashSet::new();
  let mut out = Vec::new();
  for pssh in boxes {
    let info = map_pssh(pssh);
    if seen.insert(info.raw.to_vec()) {
      out.push(info);
    }
  }
  out
}

/// Validates a raw PSSH box header and returns the DRM system name ('widevine' | 'playready')
/// or throws INVALID_PSSH for truncated, non-'pssh', or unsupported system ID boxes.
#[napi]
pub fn detect_pssh_system_id(input: Uint8Array) -> Result<String> {
  let bytes = input.as_ref();
  if bytes.len() < 28 {
    return Err(invalid_arg(
      "INVALID_PSSH",
      "Data too short to be a valid PSSH box",
    ));
  }
  if &bytes[4..8] != b"pssh" {
    return Err(invalid_arg(
      "INVALID_PSSH",
      format!(
        "Expected 'pssh' box type, found '{}'",
        String::from_utf8_lossy(&bytes[4..8])
      ),
    ));
  }
  let sys_id = &bytes[12..28];
  if sys_id == WIDEVINE_SYSTEM_ID.to_bytes().as_slice() {
    Ok("widevine".to_string())
  } else if sys_id == PLAYREADY_SYSTEM_ID.to_bytes().as_slice() {
    Ok("playready".to_string())
  } else {
    Err(invalid_arg(
      "INVALID_PSSH",
      format!("System ID '{}' is not supported", hex::encode(sys_id)),
    ))
  }
}

/// Scans an MP4 init segment (or raw concatenated PSSH bytes) for all unique PSSH boxes.
#[napi]
pub fn parse_pssh_box(input: Uint8Array) -> Result<Vec<PsshInfo>> {
  let data = input.as_ref();
  if data.is_empty() {
    return Ok(vec![]);
  }
  Ok(dedup_pssh_boxes(find_boxes_buffer(data)))
}

#[napi]
pub fn parse_pssh_base64(input: String) -> Result<Vec<PsshInfo>> {
  let compact: String = input.chars().filter(|c| !c.is_whitespace()).collect();
  if compact.is_empty() {
    return Err(invalid_arg("INVALID_PSSH", "PSSH base64 input is empty"));
  }
  let boxes = from_base64(&compact).map_err(|e| invalid_arg("INVALID_PSSH", e))?;
  Ok(dedup_pssh_boxes(boxes))
}

#[napi]
pub fn parse_pssh_hex(input: String) -> Result<Vec<PsshInfo>> {
  let compact: String = input.chars().filter(|c| !c.is_whitespace()).collect();
  if compact.is_empty() {
    return Err(invalid_arg("INVALID_PSSH", "PSSH hex input is empty"));
  }
  let boxes = from_hex(&compact).map_err(|e| invalid_arg("INVALID_PSSH", e))?;
  Ok(dedup_pssh_boxes(boxes))
}

#[napi(js_name = "PsshBox")]
pub struct JsPsshBox {
  inner: InnerPsshBox,
}

#[napi]
impl JsPsshBox {
  #[napi(factory)]
  pub fn new_widevine() -> Self {
    Self {
      inner: InnerPsshBox::new_widevine(),
    }
  }

  #[napi(factory)]
  pub fn new_playready() -> Self {
    Self {
      inner: InnerPsshBox::new_playready(),
    }
  }

  #[napi]
  pub fn set_version(&mut self, version: u8) -> Result<()> {
    if version > 1 {
      return Err(invalid_arg("INVALID_PSSH", "PSSH version must be 0 or 1"));
    }
    self.inner.version = version;
    Ok(())
  }

  #[napi]
  pub fn add_key_id(&mut self, kid_hex: String) -> Result<()> {
    let clean = kid_hex.trim().replace('-', "").to_ascii_lowercase();
    let kid = DRMKeyId::try_from(clean.as_str())
      .map_err(|()| invalid_arg("INVALID_KID", "KID must be a 16-byte hex string"))?;
    let kid_bytes = kid.to_bytes();
    self.inner.add_key_id(kid);
    if let PsshData::Widevine(ref mut wv) = self.inner.pssh_data {
      wv.key_id.push(kid_bytes);
    }
    Ok(())
  }

  #[napi]
  pub fn set_provider(&mut self, provider: String) -> Result<()> {
    match self.inner.pssh_data {
      PsshData::Widevine(ref mut wv) => {
        wv.provider = Some(provider);
        Ok(())
      }
      _ => Err(invalid_arg(
        "UNSUPPORTED_PSSH_FIELD",
        "provider is only supported for Widevine PSSH boxes",
      )),
    }
  }

  #[napi]
  pub fn set_content_id(&mut self, content_id: Uint8Array) -> Result<()> {
    match self.inner.pssh_data {
      PsshData::Widevine(ref mut wv) => {
        wv.content_id = Some(content_id.as_ref().to_vec());
        Ok(())
      }
      _ => Err(invalid_arg(
        "UNSUPPORTED_PSSH_FIELD",
        "contentId is only supported for Widevine PSSH boxes",
      )),
    }
  }

  #[napi]
  pub fn set_policy(&mut self, policy: String) -> Result<()> {
    match self.inner.pssh_data {
      PsshData::Widevine(ref mut wv) => {
        wv.policy = Some(policy);
        Ok(())
      }
      _ => Err(invalid_arg(
        "UNSUPPORTED_PSSH_FIELD",
        "policy is only supported for Widevine PSSH boxes",
      )),
    }
  }

  #[napi]
  pub fn set_protection_scheme(
    &mut self,
    #[napi(ts_arg_type = "'cenc' | 'cbc1' | 'cens' | 'cbcs'")] scheme: String,
  ) -> Result<()> {
    let parsed = match scheme.to_ascii_lowercase().as_str() {
      "cenc" => ProtectionScheme::Cenc,
      "cbc1" => ProtectionScheme::Cbc1,
      "cens" => ProtectionScheme::Cens,
      "cbcs" => ProtectionScheme::Cbcs,
      other => {
        return Err(invalid_arg(
          "INVALID_SCHEME",
          format!("Unknown protection scheme '{other}'; expected cenc, cbc1, cens, or cbcs"),
        ));
      }
    };
    match self.inner.pssh_data {
      PsshData::Widevine(ref mut wv) => {
        wv.protection_scheme = Some(parsed as i32);
        Ok(())
      }
      _ => Err(invalid_arg(
        "UNSUPPORTED_PSSH_FIELD",
        "protectionScheme is only supported for Widevine PSSH boxes",
      )),
    }
  }

  #[napi]
  pub fn to_bytes(&self) -> Uint8Array {
    Uint8Array::new(self.inner.to_bytes())
  }

  #[napi]
  pub fn to_base64(&self) -> String {
    self.inner.clone().to_base64()
  }

  #[napi]
  pub fn to_hex(&self) -> String {
    self.inner.clone().to_hex()
  }
}
