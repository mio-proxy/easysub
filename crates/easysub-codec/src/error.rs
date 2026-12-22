//! Errors returned by offline subscription parsing and node conversion.

use std::fmt;

pub type Result<T, E = CodecError> = std::result::Result<T, E>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CodecError {
    BadRequest(String),
    Unsupported(String),
}

impl fmt::Display for CodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadRequest(msg) => write!(f, "invalid request: {msg}"),
            Self::Unsupported(msg) => write!(f, "unsupported input: {msg}"),
        }
    }
}

impl std::error::Error for CodecError {}
