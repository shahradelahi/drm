use std::collections::HashMap;

use napi::bindgen_prelude::*;
use napi_derive::napi;
use vsd_mp4::{
  Mp4Parser, audio_sample_entry,
  boxes::{SchmBox, TencBox},
  children, data,
  decrypt::{CencDecrypter as InnerCencDecrypter, HlsAes128Decrypter, HlsSampleAesDecrypter},
  sample_description, visual_sample_entry,
};

use crate::error::{generic, invalid_arg};
use crate::widevine::ContentKey;

#[napi(object)]
pub struct InitSegmentEncryptionInfo {
  pub scheme: String,
  pub default_kid: String,
  pub is_protected: bool,
  pub per_sample_iv_size: u8,
  pub crypt_byte_block: u8,
  pub skip_byte_block: u8,
  pub constant_iv: Option<String>,
}

fn normalize_hex_16(input: &str, code: &str, label: &str) -> Result<[u8; 16]> {
  let clean = input.trim().replace('-', "").to_ascii_lowercase();
  let bytes = hex::decode(&clean).map_err(|e| invalid_arg(code, e))?;
  bytes
    .try_into()
    .map_err(|v: Vec<u8>| invalid_arg(code, format!("{label} must be 16 bytes, got {}", v.len())))
}

fn scheme_fourcc(scheme_type: u32) -> String {
  if scheme_type == 0 {
    return String::new();
  }
  String::from_utf8_lossy(&scheme_type.to_be_bytes()).to_string()
}

fn parse_init_encryption(init: &[u8]) -> Result<Option<InitSegmentEncryptionInfo>> {
  let schm_cell = data!();
  let tenc_cell = data!();

  Mp4Parser::new()
    .base_box("moov", children)
    .base_box("trak", children)
    .base_box("mdia", children)
    .base_box("minf", children)
    .base_box("stbl", children)
    .full_box("stsd", sample_description)
    .base_box("encv", visual_sample_entry)
    .base_box("enca", audio_sample_entry)
    .base_box("sinf", children)
    .base_box("schi", children)
    .full_box("schm", {
      let schm_cell = schm_cell.clone();
      move |mut box_| {
        *schm_cell.borrow_mut() = Some(SchmBox::new(&mut box_)?);
        Ok(())
      }
    })
    .full_box("tenc", {
      let tenc_cell = tenc_cell.clone();
      move |mut box_| {
        *tenc_cell.borrow_mut() = Some(TencBox::new(&mut box_)?);
        Ok(())
      }
    })
    .parse(init, true, true)
    .map_err(|e| invalid_arg("INVALID_INIT_SEGMENT", e))?;

  let schm = schm_cell.take();
  let tenc = tenc_cell.take();

  match tenc {
    Some(t) => Ok(Some(InitSegmentEncryptionInfo {
      scheme: schm
        .map(|s| scheme_fourcc(s.scheme_type))
        .unwrap_or_default(),
      default_kid: t.default_kid_hex(),
      is_protected: t.is_protected,
      per_sample_iv_size: t.per_sample_iv_size,
      crypt_byte_block: t.crypt_byte_block,
      skip_byte_block: t.skip_byte_block,
      constant_iv: t.constant_iv.map(hex::encode),
    })),
    None => Ok(None),
  }
}

fn select_key_for_init(init: Option<&[u8]>, keys: &[ContentKey]) -> Result<String> {
  if keys.is_empty() {
    return Err(invalid_arg(
      "INVALID_KEY",
      "ContentKey array cannot be empty",
    ));
  }

  let mut map = HashMap::with_capacity(keys.len());
  for entry in keys {
    let kid_norm = entry.kid.trim().replace('-', "").to_ascii_lowercase();
    map.insert(kid_norm, entry.key.clone());
  }

  if let Some(init_bytes) = init
    && let Some(info) = parse_init_encryption(init_bytes)?
    && let Some(matched) = map.get(&info.default_kid)
  {
    return Ok(matched.clone());
  }

  if keys.len() == 1 {
    return Ok(keys[0].key.clone());
  }

  Err(invalid_arg(
    "KEY_NOT_FOUND",
    "No matching content key found for init segment default KID",
  ))
}

/// Inspects an MP4 initialization segment and returns its CENC/CBCS encryption metadata (`schm` + `tenc`), or `null` if unencrypted.
#[napi]
pub fn inspect_init_segment(init_segment: Uint8Array) -> Result<Option<InitSegmentEncryptionInfo>> {
  parse_init_encryption(init_segment.as_ref())
}

/// Reusable CENC/CENS/CBC1/CBCS decrypter that caches parsed init-segment encryption parameters across segments.
#[napi]
pub struct CencDecrypter {
  inner: InnerCencDecrypter,
  default_kid: Option<String>,
}

#[napi]
impl CencDecrypter {
  #[napi(constructor)]
  pub fn new(key_hex: String) -> Result<Self> {
    let inner = InnerCencDecrypter::new(&key_hex).map_err(|e| invalid_arg("INVALID_KEY", e))?;
    Ok(Self {
      inner,
      default_kid: None,
    })
  }

  #[napi(factory)]
  pub fn with_init(key_hex: String, init_segment: Uint8Array) -> Result<Self> {
    let init_bytes = init_segment.as_ref();
    let default_kid = parse_init_encryption(init_bytes)?.map(|info| info.default_kid);
    let inner = InnerCencDecrypter::with_init(&key_hex, init_bytes)
      .map_err(|e| invalid_arg("INVALID_INIT_OR_KEY", e))?;
    Ok(Self { inner, default_kid })
  }

  #[napi(factory)]
  pub fn with_keys(keys: Vec<ContentKey>, init_segment: Uint8Array) -> Result<Self> {
    let init_bytes = init_segment.as_ref();
    let key_hex = select_key_for_init(Some(init_bytes), &keys)?;
    let default_kid = parse_init_encryption(init_bytes)?.map(|info| info.default_kid);
    let inner = InnerCencDecrypter::with_init(&key_hex, init_bytes)
      .map_err(|e| invalid_arg("INVALID_INIT_OR_KEY", e))?;
    Ok(Self { inner, default_kid })
  }

  #[napi(getter)]
  pub fn default_kid(&self) -> Option<String> {
    self.default_kid.clone()
  }

  #[napi]
  pub fn decrypt_segment(
    &self,
    media_segment: Uint8Array,
    init_segment: Option<Uint8Array>,
  ) -> Result<Uint8Array> {
    let decrypted = self
      .inner
      .decrypt_fragment(media_segment.as_ref().to_vec(), init_segment.as_deref())
      .map_err(|e| generic("DECRYPT_FAILED", e))?;
    Ok(Uint8Array::new(decrypted))
  }

  #[napi(ts_return_type = "Promise<Uint8Array>")]
  pub fn decrypt_segment_async(
    &self,
    media_segment: Uint8Array,
    init_segment: Option<Uint8Array>,
  ) -> AsyncTask<DecryptSegmentTask> {
    AsyncTask::new(DecryptSegmentTask {
      decrypter: self.inner.clone(),
      init_segment: init_segment.map(|b| b.as_ref().to_vec()),
      media_segment: media_segment.as_ref().to_vec(),
    })
  }

  #[napi]
  pub fn decrypt_stream(
    &self,
    stream: Uint8Array,
    init_segment: Option<Uint8Array>,
  ) -> Result<Uint8Array> {
    let mut decrypter = self.inner.clone();
    let mut reader = std::io::Cursor::new(stream.as_ref());
    let mut output = Vec::with_capacity(stream.len());
    decrypter
      .decrypt_stream(&mut reader, &mut output, init_segment.as_deref())
      .map_err(|e| generic("DECRYPT_FAILED", e))?;
    Ok(Uint8Array::new(output))
  }

  #[napi(ts_return_type = "Promise<Uint8Array>")]
  pub fn decrypt_stream_async(
    &self,
    stream: Uint8Array,
    init_segment: Option<Uint8Array>,
  ) -> AsyncTask<DecryptStreamTask> {
    AsyncTask::new(DecryptStreamTask {
      decrypter: self.inner.clone(),
      stream: stream.as_ref().to_vec(),
      init_segment: init_segment.map(|b| b.as_ref().to_vec()),
    })
  }
}

/// Decrypts a CENC/CENS/CBC1/CBCS encrypted fMP4 segment using its init segment and a 16-byte hex key.
#[napi]
pub fn decrypt_cenc_segment(
  init_segment: Option<Uint8Array>,
  media_segment: Uint8Array,
  key_hex: String,
) -> Result<Uint8Array> {
  let decrypter = InnerCencDecrypter::new(&key_hex).map_err(|e| invalid_arg("INVALID_KEY", e))?;
  let decrypted = decrypter
    .decrypt_fragment(media_segment.as_ref().to_vec(), init_segment.as_deref())
    .map_err(|e| generic("DECRYPT_FAILED", e))?;

  Ok(Uint8Array::new(decrypted))
}

/// Decrypts a CENC/CENS/CBC1/CBCS encrypted fMP4 segment by matching the init segment's default KID against ContentKey[].
#[napi]
pub fn decrypt_cenc_segment_with_keys(
  init_segment: Option<Uint8Array>,
  media_segment: Uint8Array,
  keys: Vec<ContentKey>,
) -> Result<Uint8Array> {
  let key_hex = select_key_for_init(init_segment.as_deref(), &keys)?;
  decrypt_cenc_segment(init_segment, media_segment, key_hex)
}

/// Decrypts an entire fragmented MP4 stream (init + fragments) in memory.
#[napi]
pub fn decrypt_cenc_stream(
  stream: Uint8Array,
  init_segment: Option<Uint8Array>,
  key_hex: String,
) -> Result<Uint8Array> {
  let mut decrypter =
    InnerCencDecrypter::new(&key_hex).map_err(|e| invalid_arg("INVALID_KEY", e))?;
  let mut reader = std::io::Cursor::new(stream.as_ref());
  let mut output = Vec::with_capacity(stream.len());

  decrypter
    .decrypt_stream(&mut reader, &mut output, init_segment.as_deref())
    .map_err(|e| generic("DECRYPT_FAILED", e))?;

  Ok(Uint8Array::new(output))
}

pub struct DecryptSegmentTask {
  decrypter: InnerCencDecrypter,
  init_segment: Option<Vec<u8>>,
  media_segment: Vec<u8>,
}

impl Task for DecryptSegmentTask {
  type Output = Vec<u8>;
  type JsValue = Uint8Array;

  fn compute(&mut self) -> Result<Self::Output> {
    let media = std::mem::take(&mut self.media_segment);
    self
      .decrypter
      .decrypt_fragment(media, self.init_segment.as_deref())
      .map_err(|e| generic("DECRYPT_FAILED", e))
  }

  fn resolve(&mut self, _env: Env, output: Self::Output) -> Result<Self::JsValue> {
    Ok(Uint8Array::new(output))
  }
}

/// Asynchronously decrypts a CENC/CENS/CBC1/CBCS encrypted fMP4 segment on Node's libuv thread pool.
#[napi(ts_return_type = "Promise<Uint8Array>")]
pub fn decrypt_cenc_segment_async(
  init_segment: Option<Uint8Array>,
  media_segment: Uint8Array,
  key_hex: String,
) -> Result<AsyncTask<DecryptSegmentTask>> {
  let decrypter = InnerCencDecrypter::new(&key_hex).map_err(|e| invalid_arg("INVALID_KEY", e))?;
  Ok(AsyncTask::new(DecryptSegmentTask {
    decrypter,
    init_segment: init_segment.map(|b| b.as_ref().to_vec()),
    media_segment: media_segment.as_ref().to_vec(),
  }))
}

/// Asynchronously decrypts a CENC/CENS/CBC1/CBCS encrypted fMP4 segment using ContentKey[] matching.
#[napi(ts_return_type = "Promise<Uint8Array>")]
pub fn decrypt_cenc_segment_with_keys_async(
  init_segment: Option<Uint8Array>,
  media_segment: Uint8Array,
  keys: Vec<ContentKey>,
) -> Result<AsyncTask<DecryptSegmentTask>> {
  let key_hex = select_key_for_init(init_segment.as_deref(), &keys)?;
  decrypt_cenc_segment_async(init_segment, media_segment, key_hex)
}

pub struct DecryptStreamTask {
  decrypter: InnerCencDecrypter,
  stream: Vec<u8>,
  init_segment: Option<Vec<u8>>,
}

impl Task for DecryptStreamTask {
  type Output = Vec<u8>;
  type JsValue = Uint8Array;

  fn compute(&mut self) -> Result<Self::Output> {
    let mut reader = std::io::Cursor::new(&self.stream);
    let mut output = Vec::with_capacity(self.stream.len());
    self
      .decrypter
      .decrypt_stream(&mut reader, &mut output, self.init_segment.as_deref())
      .map_err(|e| generic("DECRYPT_FAILED", e))?;
    Ok(output)
  }

  fn resolve(&mut self, _env: Env, output: Self::Output) -> Result<Self::JsValue> {
    Ok(Uint8Array::new(output))
  }
}

/// Asynchronously decrypts an entire fragmented MP4 stream on Node's libuv thread pool.
#[napi(ts_return_type = "Promise<Uint8Array>")]
pub fn decrypt_cenc_stream_async(
  stream: Uint8Array,
  init_segment: Option<Uint8Array>,
  key_hex: String,
) -> Result<AsyncTask<DecryptStreamTask>> {
  let decrypter = InnerCencDecrypter::new(&key_hex).map_err(|e| invalid_arg("INVALID_KEY", e))?;
  Ok(AsyncTask::new(DecryptStreamTask {
    decrypter,
    stream: stream.as_ref().to_vec(),
    init_segment: init_segment.map(|b| b.as_ref().to_vec()),
  }))
}

#[napi]
pub fn decrypt_hls_aes128(
  segment: Uint8Array,
  key_hex: String,
  iv_hex: String,
) -> Result<Uint8Array> {
  let key = normalize_hex_16(&key_hex, "INVALID_KEY", "HLS AES-128 key")?;
  let iv = normalize_hex_16(&iv_hex, "INVALID_IV", "HLS AES-128 IV")?;
  let decrypter = HlsAes128Decrypter::new(&key, &iv);
  Ok(Uint8Array::new(
    decrypter.decrypt(segment.as_ref().to_vec()),
  ))
}

#[napi]
pub fn decrypt_hls_sample_aes(
  segment: Uint8Array,
  key_hex: String,
  iv_hex: String,
) -> Result<Uint8Array> {
  let key = normalize_hex_16(&key_hex, "INVALID_KEY", "HLS SAMPLE-AES key")?;
  let iv = normalize_hex_16(&iv_hex, "INVALID_IV", "HLS SAMPLE-AES IV")?;
  let decrypter = HlsSampleAesDecrypter::new(&key, &iv);
  Ok(Uint8Array::new(
    decrypter.decrypt(segment.as_ref().to_vec()),
  ))
}

#[napi(js_name = "HlsAes128Decrypter")]
pub struct JsHlsAes128Decrypter {
  inner: HlsAes128Decrypter,
}

#[napi]
impl JsHlsAes128Decrypter {
  #[napi(constructor)]
  pub fn new(key_hex: String, iv_hex: String) -> Result<Self> {
    let key = normalize_hex_16(&key_hex, "INVALID_KEY", "HLS AES-128 key")?;
    let iv = normalize_hex_16(&iv_hex, "INVALID_IV", "HLS AES-128 IV")?;
    Ok(Self {
      inner: HlsAes128Decrypter::new(&key, &iv),
    })
  }

  #[napi]
  pub fn increment_iv(&mut self) {
    self.inner.increment_iv();
  }

  #[napi]
  pub fn decrypt(&self, segment: Uint8Array) -> Uint8Array {
    Uint8Array::new(self.inner.decrypt(segment.as_ref().to_vec()))
  }
}

#[napi(js_name = "HlsSampleAesDecrypter")]
pub struct JsHlsSampleAesDecrypter {
  inner: HlsSampleAesDecrypter,
}

#[napi]
impl JsHlsSampleAesDecrypter {
  #[napi(constructor)]
  pub fn new(key_hex: String, iv_hex: String) -> Result<Self> {
    let key = normalize_hex_16(&key_hex, "INVALID_KEY", "HLS SAMPLE-AES key")?;
    let iv = normalize_hex_16(&iv_hex, "INVALID_IV", "HLS SAMPLE-AES IV")?;
    Ok(Self {
      inner: HlsSampleAesDecrypter::new(&key, &iv),
    })
  }

  #[napi]
  pub fn increment_iv(&mut self) {
    self.inner.increment_iv();
  }

  #[napi]
  pub fn decrypt(&self, segment: Uint8Array) -> Uint8Array {
    Uint8Array::new(self.inner.decrypt(segment.as_ref().to_vec()))
  }
}
