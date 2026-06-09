//! Hexadecimal dump utility for debugging and logging.
//!
//! This module provides functionality to format binary data as a hexadecimal
//! dump, similar to the output of tools like `hexdump -C`.

use std::fmt;

/// Configuration for hexadecimal dump formatting.
#[derive(Debug, Clone, Copy)]
pub struct HexDumpConfig {
    /// Number of bytes per line (default: 16)
    pub bytes_per_line: usize,
    
    /// Whether to show ASCII representation (default: true)
    pub show_ascii: bool,
    
    /// Whether to show offset column (default: true)
    pub show_offset: bool,
    
    /// Offset base (default: 0)
    pub offset_base: usize,
}

impl Default for HexDumpConfig {
    fn default() -> Self {
        HexDumpConfig {
            bytes_per_line: 16,
            show_ascii: true,
            show_offset: true,
            offset_base: 0,
        }
    }
}

impl HexDumpConfig {
    /// Create a new `HexDumpConfig` with default settings.
    pub fn new() -> Self {
        Self::default()
    }
    
    /// Set the number of bytes per line.
    pub fn bytes_per_line(mut self, count: usize) -> Self {
        self.bytes_per_line = count;
        self
    }
    
    /// Set whether to show ASCII representation.
    pub fn show_ascii(mut self, show: bool) -> Self {
        self.show_ascii = show;
        self
    }
    
    /// Set whether to show offset column.
    pub fn show_offset(mut self, show: bool) -> Self {
        self.show_offset = show;
        self
    }
    
    /// Set the offset base.
    pub fn offset_base(mut self, base: usize) -> Self {
        self.offset_base = base;
        self
    }
}

/// Format binary data as a hexadecimal dump string.
///
/// # Arguments
/// * `data` - The binary data to format
/// * `config` - Configuration for the dump format
///
/// # Returns
/// * `String` - The formatted hexadecimal dump
///
/// # Examples
/// 