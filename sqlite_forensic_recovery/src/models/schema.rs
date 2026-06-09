## src/models/schema.rs
```rust
//! Schema-related data structures for SQLite forensic recovery.
//!
//! This module defines data structures representing SQLite database schema,
//! including table schemas, column definitions, and type affinities.

use std::fmt;
use std::str::FromStr;

/// SQLite type affinity as defined in the documentation.
///
/// Type affinity determines how values are stored and compared in SQLite.
/// It's derived from the declared column type in the CREATE TABLE statement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TypeAffinity {
    /// INTEGER affinity
    Integer,
    /// TEXT affinity
    Text,
    /// BLOB affinity
    Blob,
    /// REAL affinity
    Real,
    /// NUMERIC affinity
    Numeric,
}

impl TypeAffinity {
    /// Determine type affinity from a SQLite column type declaration.
    ///
    /// According to SQLite documentation:
    /// - INTEGER affinity if the declared type contains "INT"
    /// - TEXT affinity if the declared type contains "CHAR", "CLOB", or "TEXT"
    /// - BLOB affinity if the declared type contains "BLOB" or no type specified
    /// - REAL affinity if the declared type contains "REAL", "FLOA", or "DOUB"
    /// - NUMERIC affinity for everything else
    ///
    /// # Arguments
    /// * `type_name` - The column type name from SQLite schema
    ///
    /// # Returns
    /// * `TypeAffinity` - The determined type affinity
    pub fn from_declared_type(type_name: &str) -> Self {
        let upper_type = type_name.to_uppercase();
        
        if upper_type.contains("INT") {
            TypeAffinity::Integer
        } else if upper_type.contains("CHAR") || upper_type.contains("CLOB") || upper_type.contains("TEXT") {
            TypeAffinity::Text
        } else if upper_type.contains("REAL") || upper_type.contains("FLOA") || upper_type.contains("DOUB") {
            TypeAffinity::Real
        } else if upper_type.contains("BLOB") {
            TypeAffinity::Blob
        } else {
            TypeAffinity::Numeric
        }
    }
    
    /// Check if a value of this affinity can store NULL.
    ///
    /// # Returns
    /// * `bool` - True if NULL values are allowed
    pub fn can_store_null(&self) -> bool {
        // All SQLite type affinities can store NULL
        true
    }
    
    /// Get the default value for this type affinity.
    ///
    /// # Returns
    /// * `&'static str` - The default value as a string
    pub fn default_value(&self) -> &'static str {
        match self {
            TypeAffinity::Integer => "0",
            TypeAffinity::Text => "''",
            TypeAffinity::Blob => "x''",
            TypeAffinity::Real => "0.0",
            TypeAffinity::Numeric => "0",
        }
    }
}

impl fmt::Display for TypeAffinity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            TypeAffinity::Integer => "INTEGER",
            TypeAffinity::Text => "TEXT",
            TypeAffinity::Blob => "BLOB",
            TypeAffinity::Real => "REAL",
            TypeAffinity::Numeric => "NUMERIC",
        };
        write!(f, "{}", name)
    }
}

impl FromStr for TypeAffinity {
    type Err = String;
    
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_uppercase().as_str() {
            "INTEGER" => Ok(TypeAffinity::Integer),
            "TEXT" => Ok(TypeAffinity::Text),
            "BLOB" => Ok(TypeAffinity::Blob),
            "REAL" => Ok(TypeAffinity::Real),
            "NUMERIC" => Ok(TypeAffinity::Numeric),
            _ => Err(format!("Unknown type affinity: {}", s)),
        }
    }
}

/// SQLite column definition.
///
/// Represents a single column in a table schema, including its name,
/// type affinity, and whether it's part of the primary key.
#[derive(Debug, Clone, PartialEq)]
pub struct ColumnDef {
    /// Column name
    pub name: String,
    /// Type affinity derived from column type declaration
    pub type_affinity: TypeAffinity,
    /// Whether this column is part of the primary key
    pub is_primary_key: bool,
}

impl ColumnDef {
    /// Create a new column definition.
    ///
    /// # Arguments
    /// * `name` - Column name
    /// * `type_name` - Column type name from SQLite schema
    /// * `is_primary_key` - Whether this column is part of the primary key
    ///
    /// # Returns
    /// * `ColumnDef` - A new column definition
    pub fn new(name: String, type_name: &str, is_primary_key: bool) -> Self {
        ColumnDef {
            name,
            type_affinity: TypeAffinity::from_declared_type(type_name),
            is_primary_key,
        }
    }
    
    /// Create a new column definition with explicit type affinity.
    ///
    /// # Arguments
    /// * `name` - Column name
    /// * `type_affinity` - Type affinity
    /// * `is_primary_key` - Whether this column is part of the primary key
    ///
    /// # Returns
    /// * `ColumnDef` - A new column definition
    pub fn with_affinity(name: String, type_affinity: TypeAffinity, is_primary_key: bool) -> Self {
        ColumnDef {
            name,
            type_affinity,
            is_primary_key,
        }
    }
    
    /// Get the SQL type declaration for this column.
    ///
    /// # Returns
    /// * `String` - SQL type declaration
    pub fn sql_type_declaration(&self) -> String {
        let type_name = match self.type_affinity {
            TypeAffinity::Integer => "INTEGER",
            TypeAffinity::Text => "TEXT",
            TypeAffinity::Blob => "BLOB",
            TypeAffinity::Real => "REAL",
            TypeAffinity::Numeric => "NUMERIC",
        };
        
        format!("{} {}", self.name, type_name)
    }
}

impl fmt::Display for ColumnDef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.name, self.type_affinity)?;
        if self.is_primary_key {
            write!(f, " PRIMARY KEY")?;
        }
        Ok(())
    }
}

/// SQLite table schema.
///
/// Represents the schema of a single table, including its name,
/// CREATE TABLE SQL statement, and column definitions.
#[derive(Debug, Clone, PartialEq)]
pub struct TableSchema {
    /// Table name
    pub name: String,
    /// Original CREATE TABLE SQL statement
    pub sql: String,
    /// Column definitions
    pub columns: Vec<ColumnDef>,
}

impl TableSchema {
    /// Create a new table schema from SQL.
    ///
    /// # Arguments
    /// * `name` - Table name
    /// * `sql` - CREATE TABLE SQL statement
    ///
    /// # Returns
    /// * `Result<TableSchema, String>` - Parsed table schema or error
    ///
    /// # Errors
    /// * Returns `String` error message if SQL parsing fails
    pub fn from_sql(name: String, sql: String) -> Result<Self, String> {
        let columns = Self::parse_sql_columns(&sql)?;
        Ok(TableSchema {
            name,
            sql,
            columns,
        })
    }
    
    /// Create a new table schema with explicit columns.
    ///
    /// # Arguments
    /// * `name` - Table name
    /// * `sql` - CREATE TABLE SQL statement
    /// * `columns` - Column definitions
    ///
    /// # Returns
    /// * `TableSchema` - A new table schema
    pub fn new(name: String, sql: String, columns: Vec<ColumnDef>) -> Self {
        TableSchema {
            name,
            sql,
            columns,
        }
    }
    
    /// Parse column definitions from the CREATE TABLE SQL statement.
    ///
    /// This is a simplified parser that extracts column definitions from
    /// SQLite CREATE TABLE statements. It handles basic cases but may not
    /// parse all valid SQLite CREATE TABLE syntax.
    ///
    /// # Arguments
    /// * `sql` - CREATE TABLE SQL statement
    ///
    /// # Returns
    /// * `Result<Vec<ColumnDef>, String>` - Parsed column definitions or error
    ///
    /// # Errors
    /// * Returns `String` error message if parsing fails
    pub fn parse_sql_columns(sql: &str) -> Result<Vec<ColumnDef>, String> {
        let sql_upper = sql.to_uppercase();
        
        // Check if it's a CREATE TABLE statement
        if !sql_upper.starts_with("CREATE TABLE") && !sql_upper.starts_with("CREATE VIRTUAL TABLE") {
            return Err("Not a CREATE TABLE statement".to_string());
        }
        
        // Extract content between parentheses
        let start_paren = sql.find('(');
        let end_paren = sql.rfind(')');
        
        if start_paren.is_none() || end_paren.is_none() {
            return Err("No parentheses found in CREATE TABLE statement".to_string());
        }
        
        let start_idx = start_paren.unwrap() + 1;
        let end_idx = end_paren.unwrap();
        
        if start_idx >= end_idx {
            return Err("Invalid parentheses in CREATE TABLE statement".to_string());
        }
        
        let column_defs_str = &sql[start_idx..end_idx];
        
        // Split by commas, handling nested parentheses
        let mut columns = Vec::new();
        let mut current = String::new();
        let mut paren_depth = 0;
        let mut in_quotes = false;
        let mut quote_char = '\0';
        
        for ch in column_defs_str.chars() {
            match ch {
                '(' if !in_quotes => {
                    paren_depth += 1;
                    current.push(ch);
                }
                ')' if !in_quotes => {
                    paren_depth -= 1;
                    current.push(ch);
                }
                '\'' | '"' | '`' | '[' => {
                    if !in_quotes {
                        in_quotes = true;
                        quote_char = ch;
                    } else if ch == quote_char {
                        // Check for escaped quote
                        let next_char = column_defs_str.chars().nth(current.len() + 1);
                        if quote_char == '\'' || quote_char == '"' {
                            if next_char == Some(ch) {
                                // Escaped quote
                                current.push(ch);
                                continue;
                            }
                        }
                        in_quotes = false;
                    }
                    current.push(ch);
                }
                ',' if !in_quotes && paren_depth == 0 => {
                    let column_def = Self::parse_column_def(&current.trim())?;
                    if !column_def.name.is_empty() {
                        columns.push(column_def);
                    }
                    current.clear();
                }
                _ => {
                    current.push(ch);
                }
            }
        }
        
        // Don't forget the last column
        if !current.trim().is_empty() {
            let column_def = Self::parse_column_def(&current.trim())?;
            if !column_def.name.is_empty() {
                columns.push(column_def);
            }
        }
        
        if columns.is_empty() {
            return Err("No columns found in CREATE TABLE statement".to_string());
        }
        
        Ok(columns)
    }
    
    /// Parse a single column definition from SQL fragment.
    ///
    /// # Arguments
    /// * `sql_fragment` - SQL fragment containing column definition
    ///
    /// # Returns
    /// * `Result<ColumnDef, String>` - Parsed column definition or error
    fn parse_column_def(sql_fragment: &str) -> Result<ColumnDef, String> {
        // Remove any leading/trailing whitespace
        let fragment = sql_fragment.trim();
        
        // Check for empty fragment or table constraints (which start with CONSTRAINT, PRIMARY KEY, etc.)
        if fragment.is_empty() {
            return Ok(ColumnDef::new("".to_string(), "", false));
        }
        
        let fragment_upper = fragment.to_uppercase();
        if fragment_upper.starts_with("CONSTRAINT") ||
           fragment_upper.starts_with("PRIMARY KEY") ||
           fragment_upper.starts_with("UNIQUE") ||
           fragment_upper.starts_with("CHECK") ||
           fragment_upper.starts_with("FOREIGN KEY") ||
           fragment_upper.starts_with("REFERENCES") {
            // Return empty column definition for table constraints
            return Ok(ColumnDef::new("".to_string(), "", false));
        }
        
        // Extract column name (first token before whitespace or '(')
        let column_name_end = fragment.find(|c: char| c.is_whitespace() || c == '(')
            .unwrap_or(fragment.len());
        let column_name = Self::extract_column_name(&fragment[..column_name_end])?;
        
        if column_name.is_empty() {
            return Err("No column name found".to_string());
        }
        
        // Find column type and check for PRIMARY KEY
        let remaining = &fragment[column_name_end..].trim_start();
        let mut type_name = String::new();
        let mut is_primary_key = false;
        
        // Tokenize remaining part
        let tokens = Self::tokenize_sql_fragment(remaining);
        let mut i = 0;
        
        while i < tokens.len() {
            let token_upper = tokens[i].to_uppercase();
            
            // Check for INTEGER PRIMARY KEY special case
            if token_upper == "INTEGER" && i + 2 < tokens.len() &&
               tokens[i+1].to_uppercase() == "PRIMARY" && tokens[i+2].to_uppercase() == "KEY" {
                type_name = "INTEGER".to_string();
                is_primary_key = true;
                i += 3; // Skip "INTEGER PRIMARY KEY"
                continue;
            }
            
            // Check for PRIMARY KEY
            if token_upper == "PRIMARY" && i + 1 < tokens.len() && tokens[i+1].to_uppercase() == "KEY" {
                is_primary_key = true;
                i += 2; // Skip "PRIMARY KEY"
                continue;
            }
            
            // First non-name word that's not a constraint keyword is likely the type
            if type_name.is_empty() && !Self::is_constraint_keyword(&token_upper) {
                type_name = tokens[i].clone();
            }
            
            i += 1;
        }
        
        // If no type specified, default to BLOB affinity
        if type_name.is_empty() {
            type_name = "BLOB".to_string();
        }
        
        Ok(ColumnDef::new(column_name, &type_name, is_primary_key))
    }
    
    /// Tokenize SQL fragment, handling quoted identifiers.
    fn tokenize_sql_fragment(fragment: &str) -> Vec<String> {
        let mut tokens = Vec::new();
        let mut current = String::new();
        let mut in_quotes = false;
        let mut quote_char = '\0';
        
        for ch in fragment.chars() {
            if in_quotes {
                current.push(ch);
                if ch == quote_char {
                    // Check for escaped quote
                    let next_pos = current.len();
                    if quote_char == '\'' || quote_char == '"' {
                        if fragment.chars().nth(next_pos) == Some(ch) {
                            // Escaped quote, continue
                            continue;
                        }
                    }
                    in_quotes = false;
                    if !current.is_empty() {
                        tokens.push(current.clone());
                        current.clear();
                    }
                }
            } else if ch == '\'' || ch == '"' || ch == '`' || ch == '[' {
                in_quotes = true;
                quote_char = ch;
                current.push(ch);
            } else if ch.is_whitespace() {
                if !current.is_empty() {
                    tokens.push(current.clone());
                    current.clear();
                }
            } else {
                current.push(ch);
            }
        }
        
        if !current.is_empty() {
            tokens.push(current);
        }
        
        tokens
    }
    
    /// Extract column name from token, handling quoted identifiers.
    fn extract_column_name(token: &str) -> Result<String, String> {
        let trimmed = token.trim();
        
        if trimmed.is_empty() {
            return Err("Empty column name".to_string());
        }
        
        // Check for quoted identifiers
        if trimmed.starts_with('"') && trimmed.ends_with('"') {
            // Remove quotes and handle escaped quotes
            let mut result = String::new();
            let mut chars = trimmed[1..trimmed.len()-1].chars().peekable();
            while let Some(ch) = chars.next() {
                if ch == '"' {
                    // Check if it's an escaped quote
                    if chars.peek() == Some(&'"') {
                        result.push('"');
                        chars.next(); // Skip the second quote
                    } else {
                        return Err("Unmatched quote in column name".to_string());
                    }
                } else {
                    result.push(ch);
                }
            }
            Ok(result)
        } else if trimmed.starts_with('[') && trimmed.ends_with(']') {
            Ok(trimmed[1..trimmed.len()-1].to_string())
        } else if trimmed.starts_with('`') && trimmed.ends_with('`') {
            // Remove backticks
            Ok(trimmed[1..trimmed.len()-1].to_string())
        } else if trimmed.starts_with('\'') && trimmed.ends_with('\'') {
            // Single quotes are for string literals, not identifiers
            Err(format!("Invalid column name (string literal): {}", trimmed))
        } else {
            Ok(trimmed.to_string())
        }
    }
    
    /// Check if a token is a constraint keyword.
    fn is_constraint_keyword(token: &str) -> bool {
        matches!(token, 
            "CONSTRAINT" | "PRIMARY" | "KEY" | "UNIQUE" | "CHECK" | 
            "FOREIGN" | "REFERENCES