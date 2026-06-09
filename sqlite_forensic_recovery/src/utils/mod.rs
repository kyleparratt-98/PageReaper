//! Utility module for SQLite forensic recovery tool.
//!
//! This module provides various utility functions and helpers used throughout
//! the recovery process, including variable-length integer parsing and
//! hexadecimal dump formatting.

// Re-export submodules for convenient access
pub mod varint;
pub mod hex_dump;
