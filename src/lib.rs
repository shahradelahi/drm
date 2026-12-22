mod decrypt;
mod error;
mod playready;
mod pssh;
mod widevine;

pub use decrypt::*;
pub use playready::*;
pub use pssh::*;
pub use widevine::*;

use napi_derive::napi;

#[napi]
pub fn version() -> String {
  env!("CARGO_PKG_VERSION").to_string()
}
