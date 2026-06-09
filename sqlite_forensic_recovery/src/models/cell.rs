## src/models/cell.rs

```rust
//! Cell-related data structures for SQLite forensic recovery.
//!
//! This module defines the core data structures representing SQLite cells,
//! including cells, column values, and value types.

use std::fmt;
use std::io::{Cursor, Read};
use crate::models::schema::{TableSchema, TypeAffinity};
use crate::utils::varint;

/// Errors that can occur during cell parsing.
#[derive(Debug)]
pub enum ParseError {
    /// I/O error during reading.
    IoError(std::io::Error),
    /// Varint parsing error.
    VarintError(crate::utils::varint::VarintError),
    /// Schema mismatch error.
    SchemaMismatch(String),
    /// Invalid serial type.
    InvalidSerialType(u64),
    /// Invalid UTF-8 sequence in text.
    Utf8Error(std::string::FromUtf8Error),
    /// Invalid header size.
    InvalidHeaderSize(usize),
    /// Other parsing errors.
    Other(String),
}

impl std::fmt::Display for ParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ParseError::IoError(e) => write!(f, "I/O error: {}", e),
            ParseError::VarintError(e) => write!(f, "Varint error: {}", e),
            ParseError::SchemaMismatch(msg) => write!(f, "Schema mismatch: {}", msg),
            ParseError::InvalidSerialType(t) => write!(f, "Invalid serial type: {}", t),
            ParseError::Utf8Error(e) => write!(f, "UTF-8 error: {}", e),
            ParseError::InvalidHeaderSize(s) => write!(f, "Invalid header size: {}", s),
            ParseError::Other(msg) => write!(f, "Other error: {}", msg),
        }
    }
}

impl std::error::Error for ParseError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            ParseError::IoError(e) => Some(e),
            ParseError::VarintError(e) => Some(e),
            ParseError::Utf8Error(e) => Some(e),
            _ => None,
        }
    }
}

impl From<std::io::Error> for ParseError {
    fn from(err: std::io::Error) -> Self {
        ParseError::IoError(err)
    }
}

impl From<crate::utils::varint::VarintError> for ParseError {
    fn from(err: crate::utils::varint::VarintError) -> Self {
        ParseError::VarintError(err)
    }
}

impl From<std::string::FromUtf8Error> for ParseError {
    fn from(err: std::string::FromUtf8Error) -> Self {
        ParseError::Utf8Error(err)
    }
}

/// SQLite value types as defined in the file format specification.
///
/// Values can be stored in various formats within SQLite cells.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    /// NULL value
    Null,
    /// Integer value (signed 64-bit)
    Integer(i64),
    /// Floating point value (64-bit IEEE 754)
    Real(f64),
    /// Text string (UTF-8 encoded)
    Text(String),
    /// Binary data
    Blob(Vec<u8>),
}

impl Value {
    /// Get the type name of the value.
    ///
    /// # Returns
    /// * `&'static str` - The type name
    pub fn type_name(&self) -> &'static str {
        match self {
            Value::Null => "NULL",
            Value::Integer(_) => "INTEGER",
            Value::Real(_) => "REAL",
            Value::Text(_) => "TEXT",
            Value::Blob(_) => "BLOB",
        }
    }
}

impl fmt::Display for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Value::Null => write!(f, "NULL"),
            Value::Integer(i) => write!(f, "{}", i),
            Value::Real(r) => write!(f, "{}", r),
            Value::Text(t) => {
                // Escape double quotes by doubling them
                let escaped = t.replace('"', "\"\"");
                write!(f, "\"{}\"", escaped)
            }
            Value::Blob(b) => {
                if b.len() <= 16 {
                    // Simple hex encoding without external crate
                    let hex_str = b.iter()
                        .map(|byte| format!("{:02x}", byte))
                        .collect::<String>();
                    write!(f, "x'{}'", hex_str)
                } else {
                    let hex_prefix = b[..8].iter()
                        .map(|byte| format!("{:02x}", byte))
                        .collect::<String>();
                    write!(f, "x'{}...' ({} bytes)", hex_prefix, b.len())
                }
            }
        }
    }
}

/// A recovered column value with confidence score.
///
/// This represents a single column value recovered from a cell,
/// including both the parsed value and the raw bytes for verification.
#[derive(Debug, Clone)]
pub struct ColumnValue {
    /// The parsed value
    pub value: Value,
    /// The raw bytes from which the value was parsed
    pub raw_bytes: Vec<u8>,
    /// Confidence score (0.0 to 1.0) indicating reliability of recovery
    pub confidence_score: f32,
}

impl ColumnValue {
    /// Create a new ColumnValue with default confidence.
    ///
    /// # Arguments
    /// * `value` - The parsed value
    /// * `raw_bytes` - The raw bytes from which the value was parsed
    ///
    /// # Returns
    /// * `ColumnValue` - A new column value with default confidence (1.0)
    pub fn new(value: Value, raw_bytes: Vec<u8>) -> Self {
        ColumnValue {
            value,
            raw_bytes,
            confidence_score: 1.0,
        }
    }

    /// Create a new ColumnValue with specified confidence.
    ///
    /// # Arguments
    /// * `value` - The parsed value
    /// * `raw_bytes` - The raw bytes from which the value was parsed
    /// * `confidence_score` - Confidence score (0.0 to 1.0)
    ///
    /// # Returns
    /// * `ColumnValue` - A new column value
    pub fn with_confidence(value: Value, raw_bytes: Vec<u8>, confidence_score: f32) -> Self {
        let clamped_score = if confidence_score < 0.0 {
            0.0
        } else if confidence_score > 1.0 {
            1.0
        } else {
            confidence_score
        };
        
        ColumnValue {
            value,
            raw_bytes,
            confidence_score: clamped_score,
        }
    }

    /// Check if the value is NULL.
    ///
    /// # Returns
    /// * `bool` - True if the value is NULL
    pub fn is_null(&self) -> bool {
        matches!(self.value, Value::Null)
    }

    /// Get the type affinity of the value.
    ///
    /// # Returns
    /// * `TypeAffinity` - The type affinity based on the value type
    pub fn type_affinity(&self) -> TypeAffinity {
        match &self.value {
            Value::Null => TypeAffinity::Numeric,
            Value::Integer(_) => TypeAffinity::Integer,
            Value::Real(_) => TypeAffinity::Real,
            Value::Text(_) => TypeAffinity::Text,
            Value::Blob(_) => TypeAffinity::Blob,
        }
    }
}

impl fmt::Display for ColumnValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} (confidence: {:.2})", self.value, self.confidence_score)
    }
}

/// SQLite cell structure.
///
/// A cell represents a single row entry in a table or index page.
/// It contains the payload data and metadata about the cell.
#[derive(Debug, Clone)]
pub struct Cell {
    /// Size of the payload in bytes
    pub payload_size: u64,
    /// Row ID (for table leaf cells) or key (for index cells)
    pub rowid: i64,
    /// Payload data (serialized record)
    pub payload: Vec<u8>,
    /// Left child page number (for interior cells)
    pub left_child: Option<u32>,
    /// Overflow page number for large payloads
    pub overflow_page: Option<u32>,
}

impl Cell {
    /// Create a new table leaf cell.
    ///
    /// # Arguments
    /// * `payload_size` - Size of the payload in bytes
    /// * `rowid` - Row ID
    /// * `payload` - Payload data
    ///
    /// # Returns
    /// * `Cell` - A new table leaf cell
    pub fn new_table_leaf(payload_size: u64, rowid: i64, payload: Vec<u8>) -> Self {
        Cell {
            payload_size,
            rowid,
            payload,
            left_child: None,
            overflow_page: None,
        }
    }

    /// Create a new table interior cell.
    ///
    /// # Arguments
    /// * `payload_size` - Size of the payload in bytes
    /// * `rowid` - Row ID
    /// * `payload` - Payload data
    /// * `left_child` - Left child page number
    ///
    /// # Returns
    /// * `Cell` - A new table interior cell
    pub fn new_table_interior(payload_size: u64, rowid: i64, payload: Vec<u8>, left_child: u32) -> Self {
        Cell {
            payload_size,
            rowid,
            payload,
            left_child: Some(left_child),
            overflow_page: None,
        }
    }

    /// Create a new index leaf cell.
    ///
    /// # Arguments
    /// * `payload_size` - Size of the payload in bytes
    /// * `rowid` - Key value
    /// * `payload` - Payload data
    ///
    /// # Returns
    /// * `Cell` - A new index leaf cell
    pub fn new_index_leaf(payload_size: u64, rowid: i64, payload: Vec<u8>) -> Self {
        Cell {
            payload_size,
            rowid,
            payload,
            left_child: None,
            overflow_page: None,
        }
    }

    /// Create a new index interior cell.
    ///
    /// # Arguments
    /// * `payload_size` - Size of the payload in bytes
    /// * `rowid` - Key value
    /// * `payload` - Payload data
    /// * `left_child` - Left child page number
    ///
    /// # Returns
    /// * `Cell` - A new index interior cell
    pub fn new_index_interior(payload_size: u64, rowid: i64, payload: Vec<u8>, left_child: u32) -> Self {
        Cell {
            payload_size,
            rowid,
            payload,
            left_child: Some(left_child),
            overflow_page: None,
        }
    }

    /// Check if this is an interior cell.
    ///
    /// # Returns
    /// * `bool` - True if the cell has a left child (interior cell)
    pub fn is_interior(&self) -> bool {
        self.left_child.is_some()
    }

    /// Check if this is a leaf cell.
    ///
    /// # Returns
    /// * `bool` - True if the cell has no left child (leaf cell)
    pub fn is_leaf(&self) -> bool {
        self.left_child.is_none()
    }

    /// Check if the payload overflows to another page.
    ///
    /// # Returns
    /// * `bool` - True if the cell has an overflow page
    pub fn has_overflow(&self) -> bool {
        self.overflow_page.is_some()
    }

    /// Parse column values from the cell payload according to a table schema.
    ///
    /// # Arguments
    /// * `schema` - The table schema to use for parsing
    ///
    /// # Returns
    /// * `Result<Vec<ColumnValue>, ParseError>` - Parsed column values or error
    ///
    /// # Errors
    /// * Returns `ParseError` if the payload cannot be parsed according to the schema
    pub fn parse_column_values(&self, schema: &TableSchema) -> Result<Vec<ColumnValue>, ParseError> {
        let mut cursor = Cursor::new(&self.payload);
        
        // Parse header size (varint)
        let header_size = varint::read_varint(&mut cursor)? as usize;
        
        // Validate header size
        if header_size == 0 || header_size > self.payload.len() {
            return Err(ParseError::InvalidHeaderSize(header_size));
        }
        
        // Parse serial types
        let mut serial_types = Vec::new();
        let header_start = cursor.position() as usize;
        
        while (cursor.position() as usize - header_start) < header_size {
            let serial_type = varint::read_varint(&mut cursor)?;
            serial_types.push(serial_type);
        }
        
        // Validate column count matches schema
        if serial_types.len() != schema.columns.len() {
            return Err(ParseError::SchemaMismatch(format!(
                "Column count mismatch: schema has {}, record has {}",
                schema.columns.len(),
                serial_types.len()
            )));
        }
        
        // Parse column values according to serial types
        let mut column_values = Vec::with_capacity(serial_types.len());
        
        for (i, &serial_type) in serial_types.iter().enumerate() {
            let column_def = &schema.columns[i];
            let (value, raw_bytes) = Self::parse_serial_type(&mut cursor, serial_type)?;
            
            // Start with full confidence, will be adjusted by ConfidenceScorer later
            column_values.push(ColumnValue::with_confidence(value, raw_bytes, 1.0));
        }
        
        Ok(column_values)
    }
    
    /// Parse a value from a serial type according to SQLite record format.
    ///
    /// # Arguments
    /// * `cursor` - Cursor positioned at the value data
    /// * `serial_type` - Serial type value from record header
    ///
    /// # Returns
    /// * `Result<(Value, Vec<u8>), ParseError>` - Parsed value and raw bytes
    fn parse_serial_type(cursor: &mut Cursor<&[u8]>, serial_type: u64) -> Result<(Value, Vec<u8>), ParseError> {
        match serial_type {
            // NULL value
            0 => Ok((Value::Null, Vec::new())),
            
            // 1-byte integer
            1 => {
                let mut buf = [0u8; 1];
                cursor.read_exact(&mut buf)?;
                Ok((Value::Integer(buf[0] as i64), buf.to_vec()))
            },
            
            // 2-byte big-endian integer
            2 => {
                let mut buf = [0u8; 2];
                cursor.read_exact(&mut buf)?;
                let value = i16::from_be_bytes(buf) as i64;
                Ok((Value::Integer(value), buf.to_vec()))
            },
            
            // 3-byte big-endian integer
            3 => {
                let mut buf = [0u8; 3];
                cursor.read_exact(&mut buf)?;
                // 24-bit big-endian integer
                let value = ((buf[0] as i64) << 16) | ((buf[1] as i64) << 8) | (buf[2] as i64);
                // Sign extend if negative
                let value = if (buf[0] & 0x80) != 0 {
                    value | (-1i64 << 24)
                } else {
                    value
                };
                Ok((Value::Integer(value), buf.to_vec()))
            },
            
            // 4-byte big-endian integer
            4 => {
                let mut buf = [0u8; 4];
                cursor.read_exact(&mut buf)?;
                let value = i32::from_be_bytes(buf) as i64;
                Ok((Value::Integer(value), buf.to_vec()))
            },
            
            // 6-byte big-endian integer
            5 => {
                let mut buf = [0u8; 6];
                cursor.read_exact(&mut buf)?;
                // 48-bit big-endian integer
                let value = ((buf[0] as i64) << 40) |
                           ((buf[1] as i64) << 32) |
                           ((buf[2] as i64) << 24) |
                           ((buf[3] as i64) << 16) |
                           ((buf[4] as i64) << 8) |
                           (buf[5] as i64);
                // Sign extend if negative
                let value = if (buf[0] & 0x80) != 0 {
                    value | (-1i64 << 48)
                } else {
                    value
                };
                Ok((Value::Integer(value), buf.to_vec()))
            },
            
            // 8-byte big-endian integer
            6 => {
                let mut buf = [0u8; 8];
                cursor.read_exact(&mut buf)?;
                let value = i64::from_be_bytes(buf);
                Ok((Value::Integer(value), buf.to_vec()))
            },
            
            // 8-byte IEEE 754 float
            7 => {
                let mut buf = [0u8; 8];
                cursor.read_exact(&mut buf)?;
                let value = f64::from_be_bytes(buf);
                Ok((Value::Real(value), buf.to_vec()))
            },
            
            // Integer constant 0
            8 => Ok((Value::Integer(0), Vec::new())),
            
            // Integer constant 1
            9 => Ok((Value::Integer(1), Vec::new())),
            
            // Reserved (10-12)
            10 | 11 | 12 => {
                Err(ParseError::InvalidSerialType(serial_type))
            },
            
            // BLOB of size (n-12)/2
            n if n % 2 == 0 && n >= 12 => {
                let size = ((n - 12