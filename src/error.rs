use napi::{Error, Status};

pub fn invalid_arg(code: &str, msg: impl std::fmt::Display) -> Error {
  Error::new(Status::InvalidArg, format!("{code}: {msg}"))
}

pub fn generic(code: &str, msg: impl std::fmt::Display) -> Error {
  Error::new(Status::GenericFailure, format!("{code}: {msg}"))
}
