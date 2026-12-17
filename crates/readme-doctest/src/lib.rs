//! Compiles the Rust code blocks of the repository's `README.md` as doctests
//! (`cargo test --workspace`), so the usage example stays in step with the API
//! of `ers-verify`. This crate has no code of its own.
#![doc = include_str!("../../../README.md")]
