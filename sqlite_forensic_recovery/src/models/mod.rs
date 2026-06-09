## src/models/mod.rs
```rust
//! Data models for SQLite forensic recovery.
//!
//! This module contains all the data structures used throughout the recovery
//! process, including pages, cells, schemas, and recovered rows.

pub mod page;
pub mod cell;
pub mod schema;

// Re-export commonly used types for convenience
pub use page::{Page, PageHeader};
pub use cell::{Cell, ColumnValue, Value, ParseError};
pub use schema::{TableSchema, ColumnDef, TypeAffinity};

/// A recovered row from the database.
///
/// This structure represents a single row recovered from the database,
/// including its table name, rowid, column values, and overall confidence score.
#[derive(Debug, Clone)]
pub struct RecoveredRow {
    /// Name of the table this row belongs to
    pub table_name: String,
    /// Row ID (or key for index rows)
    pub rowid: i64,
    /// Recovered column values
    pub columns: Vec<ColumnValue>,
    /// Overall confidence score for this row (0.0 to 1.0)
    pub overall_confidence: f32,
}

impl RecoveredRow {
    /// Create a new recovered row.
    ///
    /// # Arguments
    /// * `table_name` - Name of the table
    /// * `rowid` - Row ID
    /// * `columns` - Column values
    ///
    /// # Returns
    /// * `RecoveredRow` - A new recovered row with default confidence (1.0)
    pub fn new(table_name: String, rowid: i64, columns: Vec<ColumnValue>) -> Self {
        RecoveredRow {
            table_name,
            rowid,
            columns,
            overall_confidence: 1.0,
        }
    }

    /// Create a new recovered row with specified confidence.
    ///
    /// # Arguments
    /// * `table_name` - Name of the table
    /// * `rowid` - Row ID
    /// * `columns` - Column values
    /// * `overall_confidence` - Overall confidence score (0.0 to 1.0)
    ///
    /// # Returns
    /// * `RecoveredRow` - A new recovered row
    pub fn with_confidence(
        table_name: String,
        rowid: i64,
        columns: Vec<ColumnValue>,
        overall_confidence: f32,
    ) -> Self {
        let clamped_confidence = if overall_confidence < 0.0 {
            0.0
        } else if overall_confidence > 1.0 {
            1.0
        } else {
            overall_confidence
        };

        RecoveredRow {
            table_name,
            rowid,
            columns,
            overall_confidence: clamped_confidence,
        }
    }

    /// Get the number of columns in this row.
    ///
    /// # Returns
    /// * `usize` - Number of columns
    pub fn column_count(&self) -> usize {
        self.columns.len()
    }

    /// Get a column value by index.
    ///
    /// # Arguments
    /// * `index` - Column index (0-based)
    ///
    /// # Returns
    /// * `Option<&ColumnValue>` - Reference to column value if index is valid
    pub fn get_column(&self, index: usize) -> Option<&ColumnValue> {
        self.columns.get(index)
    }

    /// Get a column value by name using the table schema.
    ///
    /// # Arguments
    /// * `schema` - Table schema containing column definitions
    /// * `name` - Column name to look up
    ///
    /// # Returns
    /// * `Option<&ColumnValue>` - Reference to column value if column exists
    ///
    /// # Note
    /// This method requires the table schema to map column names to indices.
    /// Returns `None` if the column name is not found in the schema or if
    /// the column index is out of range.
    pub fn get_column_by_name(&self, schema: &TableSchema, name: &str) -> Option<&ColumnValue> {
        schema.columns
            .iter()
            .position(|col| col.name == name)
            .and_then(|idx| self.columns.get(idx))
    }

    /// Calculate the overall confidence based on column confidences.
    ///
    /// This method calculates a weighted average of column confidence scores.
    /// Columns with NULL values may have different weights.
    ///
    /// # Returns
    /// * `f32` - Calculated overall confidence (0.0 to 1.0)
    pub fn calculate_confidence(&self) -> f32 {
        if self.columns.is_empty() {
            return 1.0;
        }

        let mut total_weight = 0.0;
        let mut weighted_sum = 0.0;

        for column in &self.columns {
            // Give higher weight to non-NULL columns
            let weight = if column.is_null() { 0.5 } else { 1.0 };
            weighted_sum += column.confidence_score * weight;
            total_weight += weight;
        }

        if total_weight == 0.0 {
            0.0
        } else {
            weighted_sum / total_weight
        }
    }

    /// Update the overall confidence by recalculating from column confidences.
    pub fn update_confidence(&mut self) {
        self.overall_confidence = self.calculate_confidence();
    }

    /// Check if this row has any columns with low confidence.
    ///
    /// # Arguments
    /// * `threshold` - Confidence threshold (default: 0.5)
    ///
    /// # Returns
    /// * `bool` - True if any column has confidence below threshold
    pub fn has_low_confidence_columns(&self, threshold: f32) -> bool {
        self.columns.iter().any(|col| col.confidence_score < threshold)
    }

    /// Get a summary string for this row.
    ///
    /// # Returns
    /// * `String` - Summary string showing table name, rowid, and confidence
    pub fn summary(&self) -> String {
        format!(
            "Row {{ table: {}, rowid: {}, columns: {}, confidence: {:.2} }}",
            self.table_name,
            self.rowid,
            self.columns.len(),
            self.overall_confidence
        )
    }

    /// Get column names from a schema and return them in order.
    ///
    /// This is a convenience method for output modules that need to know
    /// column names in the correct order.
    ///
    /// # Arguments
    /// * `schema` - Table schema containing column definitions
    ///
    /// # Returns
    /// * `Vec<String>` - Vector of column names in schema order
    pub fn column_names(&self, schema: &TableSchema) -> Vec<String> {
        schema.columns.iter()
            .map(|col| col.name.clone())
            .collect()
    }

    /// Validate that this row matches the given schema.
    ///
    /// Checks if the number of columns in this row matches the number
    /// of columns in the schema.
    ///
    /// # Arguments
    /// * `schema` - Table schema to validate against
    ///
    /// # Returns
    /// * `bool` - True if column counts match
    pub fn validate_against_schema(&self, schema: &TableSchema) -> bool {
        self.columns.len() == schema.columns.len()
    }
}

impl std::fmt::Display for RecoveredRow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} (rowid: {}, confidence: {:.2})", 
               self.table_name, self.rowid, self.overall_confidence)?;
        
        if !self.columns.is_empty() {
            write!(f, " [")?;
            for (i, col) in self.columns.iter().enumerate() {
                if i > 0 {
                    write!(f, ", ")?;
                }
                write!(f, "{}", col)?;
            }
            write!(f, "]")?;
        }
        
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::cell::{ColumnValue, Value};
    use crate::models::schema::{ColumnDef, TypeAffinity};

    fn create_test_schema() -> TableSchema {
        TableSchema::new(
            "test_table".to_string(),
            "CREATE TABLE test_table (id INTEGER PRIMARY KEY, name TEXT, value REAL)".to_string(),
            vec![
                ColumnDef::with_affinity("id".to_string(), TypeAffinity::Integer, true),
                ColumnDef::with_affinity("name".to_string(), TypeAffinity::Text, false),
                ColumnDef::with_affinity("value".to_string(), TypeAffinity::Real, false),
            ]
        )
    }

    #[test]
    fn test_recovered_row_new() {
        let columns = vec![
            ColumnValue::new(Value::Integer(42), vec![42], 0.8),
            ColumnValue::new(Value::Text("test".to_string()), b"test".to_vec(), 0.9),
        ];
        
        let row = RecoveredRow::new("test_table".to_string(), 123, columns.clone());
        
        assert_eq!(row.table_name, "test_table");
        assert_eq!(row.rowid, 123);
        assert_eq!(row.columns.len(), 2);
        assert_eq!(row.overall_confidence, 1.0);
        assert_eq!(row.columns[0].confidence_score, 0.8);
        assert_eq!(row.columns[1].confidence_score, 0.9);
    }

    #[test]
    fn test_recovered_row_with_confidence() {
        let columns = vec![
            ColumnValue::new(Value::Integer(42), vec![42], 0.8),
            ColumnValue::new(Value::Text("test".to_string()), b"test".to_vec(), 0.9),
        ];
        
        let row = RecoveredRow::with_confidence(
            "test_table".to_string(),
            123,
            columns.clone(),
            0.85
        );
        
        assert_eq!(row.table_name, "test_table");
        assert_eq!(row.rowid, 123);
        assert_eq!(row.columns.len(), 2);
        assert_eq!(row.overall_confidence, 0.85);
    }

    #[test]
    fn test_recovered_row_confidence_clamping() {
        let columns = vec![ColumnValue::new(Value::Null, vec![], 0.5)];
        
        // Test clamping below 0
        let row1 = RecoveredRow::with_confidence("table".to_string(), 1, columns.clone(), -0.5);
        assert_eq!(row1.overall_confidence, 0.0);
        
        // Test clamping above 1
        let row2 = RecoveredRow::with_confidence("table".to_string(), 2, columns.clone(), 1.5);
        assert_eq!(row2.overall_confidence, 1.0);
        
        // Test normal value
        let row3 = RecoveredRow::with_confidence("table".to_string(), 3, columns.clone(), 0.75);
        assert_eq!(row3.overall_confidence, 0.75);
    }

    #[test]
    fn test_recovered_row_column_count() {
        let columns = vec![
            ColumnValue::new(Value::Integer(1), vec![1], 1.0),
            ColumnValue::new(Value::Integer(2), vec![2], 1.0),
            ColumnValue::new(Value::Integer(3), vec![3], 1.0),
        ];
        
        let row = RecoveredRow::new("table".to_string(), 1, columns);
        assert_eq!(row.column_count(), 3);
    }

    #[test]
    fn test_recovered_row_get_column() {
        let columns = vec![
            ColumnValue::new(Value::Integer(1), vec![1], 0.8),
            ColumnValue::new(Value::Integer(2), vec![2], 0.9),
        ];
        
        let row = RecoveredRow::new("table".to_string(), 1, columns);
        
        assert!(row.get_column(0).is_some());
        assert!(row.get_column(1).is_some());
        assert!(row.get_column(2).is_none());
        
        if let Some(col) = row.get_column(0) {
            assert_eq!(col.confidence_score, 0.8);
        }
    }

    #[test]
    fn test_recovered_row_get_column_by_name() {
        let schema = create_test_schema();
        let columns = vec![
            ColumnValue::new(Value::Integer(42), vec![42], 0.8),
            ColumnValue::new(Value::Text("test".to_string()), b"test".to_vec(), 0.9),
            ColumnValue::new(Value::Real(3.14), vec![], 0.7),
        ];
        
        let row = RecoveredRow::new("test_table".to_string(), 123, columns);
        
        // Test existing columns
        assert!(row.get_column_by_name(&schema, "id").is_some());
        assert!(row.get_column_by_name(&schema, "name").is_some());
        assert!(row.get_column_by_name(&schema, "value").is_some());
        
        // Test non-existent column
        assert!(row.get_column_by_name(&schema, "nonexistent").is_none());
        
        // Verify values
        if let Some(col) = row.get_column_by_name(&schema, "id") {
            assert!(matches!(col.value, Value::Integer(42)));
        }
        
        if let Some(col) = row.get_column_by_name(&schema, "name") {
            assert!(matches!(col.value, Value::Text(ref s) if s == "test"));
        }
    }

    #[test]
    fn test_recovered_row_get_column_by_name_mismatched_schema() {
        let schema = create_test_schema();
        let columns = vec![
            ColumnValue::new(Value::Integer(42), vec![42], 0.8),
            // Only 2 columns instead of 3
            ColumnValue::new(Value::Text("test".to_string()), b"test".to_vec(), 0.9),
        ];
        
        let row = RecoveredRow::new("test_table".to_string(), 123, columns);
        
        // Should return None for columns beyond available indices
        assert!(row.get_column_by_name(&schema, "value").is_none());
    }

    #[test]
    fn test_recovered_row_calculate_confidence() {
        // Test with no columns
        let row1 = RecoveredRow::new("table".to_string(), 1, vec![]);
        assert_eq!(row1.calculate_confidence(), 1.0);
        
        // Test with NULL column (lower weight)
        let columns2 = vec![
            ColumnValue::new(Value::Null, vec![], 0.5), // weight 0.5
        ];
        let row2 = RecoveredRow::new("table".to_string(), 2, columns2);
        assert_eq!(row2.calculate_confidence(), 0.5);
        
        // Test with mixed columns
        let columns3 = vec![
            ColumnValue::new(Value::Null, vec![], 0.4),        // weight 0.5
            ColumnValue::new(Value::Integer(1), vec![1], 0.8),  // weight 1.0
            ColumnValue::new(Value::Text("a".to_string()), b"a".to_vec(), 0.6), // weight 1.0
        ];
        let row3 = RecoveredRow::new("table".to_string(), 3, columns3);
        let expected = (0.4 * 0.5 + 0.8 * 1.0 + 0.6 * 1.0) / (0.5 + 1.0 + 1.0);
        assert!((row3.calculate_confidence() - expected).abs() < 0.0001);
    }

    #[test]
    fn test_recovered_row_update_confidence() {
        let columns = vec![
            ColumnValue::new(Value::Null, vec![], 0.4),
            ColumnValue::new(Value::Integer(1), vec![1], 0.8),
        ];
        
        let mut row = RecoveredRow::with_confidence("table".to_string(), 1, columns, 1.0);
        assert_eq!(row.overall_confidence, 1.0);
        
        row.update_confidence();
        let expected = (0.4 * 0.5 + 0.8 * 1.0) / (0.5 + 1.0);
        assert!((row.overall_confidence - expected).abs() < 0.0001);
    }

    #[test]
    fn test_recovered_row_has_low_confidence_columns() {
        let columns = vec![
            ColumnValue::new(Value::Integer(1), vec![1], 0.3), // low confidence
            ColumnValue::new(Value::Integer(2), vec![2], 0.8), // high confidence
        ];
        
        let row = RecoveredRow::new("table".to_string(), 1, columns);
        
        assert!(row.has_low_confidence_columns(0.5));
        assert!(row.has_low_confidence_columns(0.4));
        assert!(!row.has_low_confidence_columns(0.2));
    }

    #[test]
    fn test_recovered_row_summary() {
        let columns = vec![
            ColumnValue::new(Value::Integer(1), vec![1], 0.8),
            ColumnValue::new(Value::Integer(2), vec![2], 0.9),
        ];
        
        let row = RecoveredRow::with_confidence("test_table".to_string(), 123, columns, 0.85);
        let summary = row.summary();
        
        assert!(summary.contains("test_table"));
        assert!(summary.contains("123"));
        assert!(summary.contains("2"));
        assert!(summary.contains("0.85"));
    }

    #[test]
    fn test_recovered_row_display() {
        let columns = vec![
            ColumnValue::new(Value::Integer(42), vec![42], 0.8),
            ColumnValue::new(Value::Text("test".to_string()), b"test".to_vec(),