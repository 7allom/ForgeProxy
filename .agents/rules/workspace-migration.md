---
trigger: model_decision
description: Detailed checklist for executing ForgeProxy Cargo workspace migration phases (WORKSPACE_PLAN.md), breaking module cycles, and splitting files over 100 KB.
---

# Workspace Migration Checklist

Apply this checklist whenever performing Phase 0 cycle-breaking refactors, creating crates under `crates/`, or splitting >100 KB source files.

## Pre-Flight
- Run `git status -sb` and verify you are on the intended feature branch with no unintended dirty files.
- Review the target phase in `WORKSPACE_PLAN.md` and confirm all prerequisite phases pass `cargo check --all-targets --locked` and `cargo test --locked`.

## Structural Move Discipline
- **Zero behavior change:** Keep all public CLI flags, exit codes, serde field names (`#[serde(rename = ...)]` / defaults), SQLite schemas, and UI behavior identical.
- **Keep imports explicit:** Replace `crate::` references with explicit crate imports (`forgeproxy_core::...`, `forgeproxy_net::...`) as each crate is extracted; avoid wildcard `pub use *` chains that hide dependency edges.
- **Check inline paths too:** Audit both `use crate::...` statements and inline `crate::<mod>::...` paths—inline references create the same compile-time dependency edge.
- **Keep `tools/update_cwe.py` in sync:** Whenever `IssueDef` constants move (e.g., `src/scan.rs` → `src/findings.rs` → `crates/forgeproxy-core/src/findings.rs`), update `tools/update_cwe.py` and `.github/workflows/cwe-check.yml` so `python3 tools/update_cwe.py` still locates every CWE constant.

## Splitting Files Over 100 KB
- Split along existing domain boundaries (e.g., subcommand handlers in `cli`, tab panels in `ui_tools`, protocol vs. model in `interactor`, passive/active/OAST in `scan`).
- Move large `#[cfg(test)] mod tests` blocks into a sibling `tests.rs` submodule (`#[cfg(test)] mod tests;`) when it clarifies production code.
- Keep re-exports in `mod.rs` minimal and intentional so callers do not break unnecessarily during incremental phases.

## Phase Verification Gate
Run all of the following before marking a phase complete:
1. Dependency check: confirm 0 upward/cyclic edges across target crate boundaries.
2. `cargo fmt --all -- --check` (or format touched files cleanly).
3. `RUSTFLAGS="-D warnings" cargo check --workspace --all-targets --locked` (or without `--workspace` during Phase 0).
4. `RUSTFLAGS="-D warnings" cargo clippy --workspace --all-targets --locked` (or without `--workspace` during Phase 0).
5. `cargo test --workspace --locked` (or `cargo test --locked` during Phase 0).
