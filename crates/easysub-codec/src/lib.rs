//! Lightweight, offline proxy subscription codec.
//!
//! Intentionally free of HTTP, async runtime, caching, or template dependencies so
//! desktop clients (`miobox`, `miocat`) and servers (`easysub`) share one canonical
//! protocol parser and exporter.

pub mod error;
pub mod export;
pub mod model;
pub mod parser;
pub mod structured;
