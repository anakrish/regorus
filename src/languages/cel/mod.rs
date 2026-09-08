// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! CEL (Common Expression Language) frontend: parser and RVM compiler.
//!
//! See the top-level `cel` module (in `src/cel.rs`) for the public API.
//!
//! `pattern_type_mismatch` is allowed: the parser/compiler destructure `&Vec`
//! / `&CelExpr` arguments with value patterns. `as_conversions` is allowed:
//! numeric conversions here are the explicit, domain-checked `i64`/`u64`/`f64`
//! casts required by CEL's 64-bit numeric model.

#![allow(clippy::pattern_type_mismatch, clippy::as_conversions)]

pub mod ast;
pub(crate) mod compiler;
pub mod error;
pub(crate) mod parser;

pub use error::CelError;
