// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! CEL (Common Expression Language) error types.

use crate::lexer::{Source, Span};
use alloc::string::{String, ToString as _};

/// Errors produced while parsing, compiling, or evaluating CEL expressions.
#[derive(Debug, thiserror::Error)]
pub enum CelError {
    /// The source text could not be parsed (or lexed).
    #[error("{0}")]
    Parse(String),

    /// The expression parsed but could not be compiled to RVM bytecode.
    #[error("{0}")]
    Compile(String),

    /// Evaluation ran to completion but the result was an error
    /// (CEL's `Undefined` result value).
    #[error("runtime error: {0}")]
    Runtime(String),

    /// A VM/limit error surfaced during evaluation.
    #[error("{0}")]
    Vm(String),
}

/// Wrap a source span into a positional error message.
pub fn span_message(span: &Span, kind: &str, msg: &str) -> String {
    span.message(kind, msg)
}

/// Wrap a source position into a positional error message.
pub fn source_message(source: &Source, line: u32, col: u32, kind: &str, msg: &str) -> String {
    source.message(line, col, kind, msg)
}

/// Convert a [`CelError`] into an `anyhow` error.
#[allow(unused_imports)]
pub fn to_anyhow(err: CelError) -> anyhow::Error {
    anyhow::anyhow!(err.to_string())
}
