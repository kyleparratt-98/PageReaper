//! SQLite variable-length integer (varint) parsing and serialization.
//!
//! SQLite uses a variable-length integer format that can store integers
//! from 0 to 2^64-1 in 1 to 9 bytes. The encoding is described in the
//! SQLite documentation: https://www.sqlite.org/fileformat2.html#varint

use std::io::{Cursor, Read, Write};
use byteorder::{BigEndian, ReadBytesExt, WriteBytesExt};

/// Errors that can occur during varint parsing.
#[derive(Debug)]
pub enum VarintError {
    /// The varint encoding is invalid or malformed.
    InvalidEncoding,
    
    /// The varint value exceeds the maximum allowed size.
    ValueTooLarge,
    
    /// End of file reached before completing varint.
    UnexpectedEof,
    
    /// I/O error during reading.
    IoError(std::io::Error),
}

impl From<std::io::Error> for VarintError {
    fn from(err: std::io::Error) -> Self {
        VarintError::IoError(err)
    }
}

impl std::fmt::Display for VarintError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            VarintError::InvalidEncoding => write!(f, "Invalid varint encoding"),
            VarintError::ValueTooLarge => write!(f, "Varint value too large"),
            VarintError::UnexpectedEof => write!(f, "Unexpected EOF while reading varint"),
            VarintError::IoError(e) => write!(f, "I/O error: {}", e),
        }
    }
}

impl std::error::Error for VarintError {}

/// Parse a varint from a byte slice.
///
/// # Arguments
/// * `data` - The byte slice containing the varint
///
/// # Returns
/// * `Ok((value, bytes_read))` - The parsed value and number of bytes consumed
/// * `Err(VarintError)` - If parsing fails
///
/// # Examples
/// 