// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

mod arithmetic;
mod comparison;
mod comprehension;
mod context;
#[cfg(feature = "bench-fold-inline")]
mod data_index;
#[cfg(feature = "bench-fold-inline")]
pub(crate) mod decision_plan;
mod dispatch;
#[cfg(all(feature = "bench-entry-fast", not(feature = "allocator-memory-limits")))]
mod entry;
mod errors;
mod execution;
mod execution_model;
#[cfg(feature = "explanations")]
mod explain;
mod functions;
#[cfg(feature = "bench-input-slots")]
pub(crate) mod fused;
#[cfg(feature = "bench-rule-group-lower")]
pub(crate) mod join_rows;
mod loops;
mod machine;
#[cfg(feature = "explanations")]
mod partial_eval;
#[cfg(feature = "bench-prepared-input")]
pub(crate) mod prepared_input;
#[cfg(feature = "bench-rule-index")]
pub(crate) mod rule_index;
mod rules;
mod state;
mod virtual_data;

/// Inclusive TSC cycles and hit counts per program counter, for profiling.
#[cfg(feature = "bench-opcode-profile")]
pub mod opcode_profile {
    use core::sync::atomic::{AtomicU64, Ordering::Relaxed};

    /// One slot for every possible program counter.
    pub const SLOTS: usize = crate::rvm::program::Program::MAX_INSTRUCTIONS;
    pub(super) static CYCLES: [AtomicU64; SLOTS] = [const { AtomicU64::new(0) }; SLOTS];
    pub(super) static HITS: [AtomicU64; SLOTS] = [const { AtomicU64::new(0) }; SLOTS];
    static CLOCK: std::sync::OnceLock<fn() -> u64> = std::sync::OnceLock::new();

    /// Registers the cycle counter (the crate forbids the `unsafe` a TSC read needs).
    pub fn set_clock(clock: fn() -> u64) {
        let _ = CLOCK.set(clock);
    }

    #[inline(always)]
    pub(super) fn now() -> u64 {
        CLOCK.get().map_or(0, |clock| clock())
    }

    #[inline(always)]
    pub(super) fn record(pc: usize, start: u64) {
        if let (Some(c), Some(h)) = (CYCLES.get(pc), HITS.get(pc)) {
            c.fetch_add(now().wrapping_sub(start), Relaxed);
            h.fetch_add(1, Relaxed);
        }
    }

    /// Returns (pc, inclusive cycles, hits) for every executed pc and resets the counters.
    pub fn take() -> std::vec::Vec<(usize, u64, u64)> {
        CYCLES
            .iter()
            .zip(&HITS)
            .enumerate()
            .filter_map(|(pc, (cycles, hits))| {
                let h = hits.swap(0, Relaxed);
                let c = cycles.swap(0, Relaxed);
                (h > 0).then_some((pc, c, h))
            })
            .collect()
    }

    pub fn tsc() -> u64 {
        now()
    }
}

pub use context::{CallRuleContext, IterationState, LoopContext};
pub use errors::{Result, VmError};
pub use execution_model::{ExecutionMode, ExecutionState, SuspendReason};
pub use machine::RegoVM;
#[cfg(feature = "bench-prepared-input")]
pub use prepared_input::PreparedInput;
