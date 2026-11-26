// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#[cfg(feature = "azure_policy")]
mod azure_policy_builtins;

#[cfg(feature = "coverage")]
mod coverage;

mod engine;
mod lexer;
mod parser;
mod value;

#[cfg(feature = "cedar")]
#[path = "cedar.rs"]
#[allow(dead_code)]
mod cedar_conformance;

#[cfg(feature = "azure_policy")]
mod azure_policy;

#[cfg(feature = "rvm")]
mod explanation_corpus;

#[cfg(feature = "rvm")]
mod rvm;
