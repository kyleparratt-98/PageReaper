//! Page-related data structures for SQLite forensic recovery.
//!
//! This module defines the core data structures representing SQLite pages,
//! including page types and page headers.

use std::fmt;

/// SQLite page types as defined in the file format specification.
///
/// Each page in an SQLite database file has a type identifier in its header.
/// The type determines the page's structure and purpose.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Page {
    /// Table leaf page (0x0D)
    TableLeaf,
    /// Table interior page (0x05)
    TableInterior,
    /// Index leaf page (0x0A)
    IndexLeaf,
    /// Index interior page (0x02)
    IndexInterior,
    /// Free page (0x00)
    Free,
    /// Payload overflow page (0x00, but distinguished by context)
    PayloadOverflow,
}

impl Page {
    /// Convert a byte value to a Page enum variant.
    ///
    /// # Arguments
    /// * `byte` - The page type byte from the SQLite page header
    ///
    /// # Returns
    /// * `Some(Page)` - The corresponding page type if valid
    /// * `None` - If the byte doesn't correspond to a known page type
    pub fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            0x0D => Some(Page::TableLeaf),
            0x05 => Some(Page::TableInterior),
            0x0A => Some(Page::IndexLeaf),
            0x02 => Some(Page::IndexInterior),
            0x00 => Some(Page::Free),
            _ => None,
        }
    }

    /// Convert a Page enum variant to its byte representation.
    ///
    /// # Returns
    /// * `u8` - The byte value representing this page type
    pub fn to_byte(&self) -> u8 {
        match self {
            Page::TableLeaf => 0x0D,
            Page::TableInterior => 0x05,
            Page::IndexLeaf => 0x0A,
            Page::IndexInterior => 0x02,
            Page::Free => 0x00,
            Page::PayloadOverflow => 0x00,
        }
    }

    /// Check if this page type is a leaf page.
    ///
    /// # Returns
    /// * `bool` - True if the page is a leaf page
    pub fn is_leaf(&self) -> bool {
        matches!(self, Page::TableLeaf | Page::IndexLeaf)
    }

    /// Check if this page type is an interior page.
    ///
    /// # Returns
    /// * `bool` - True if the page is an interior page
    pub fn is_interior(&self) -> bool {
        matches!(self, Page::TableInterior | Page::IndexInterior)
    }

    /// Check if this page type is a table page.
    ///
    /// # Returns
    /// * `bool` - True if the page is a table page
    pub fn is_table(&self) -> bool {
        matches!(self, Page::TableLeaf | Page::TableInterior)
    }

    /// Check if this page type is an index page.
    ///
    /// # Returns
    /// * `bool` - True if the page is an index page
    pub fn is_index(&self) -> bool {
        matches!(self, Page::IndexLeaf | Page::IndexInterior)
    }

    /// Check if this page type is a free page.
    ///
    /// # Returns
    /// * `bool` - True if the page is a free page
    pub fn is_free(&self) -> bool {
        matches!(self, Page::Free)
    }

    /// Check if this page type is a payload overflow page.
    ///
    /// # Returns
    /// * `bool` - True if the page is a payload overflow page
    pub fn is_payload_overflow(&self) -> bool {
        matches!(self, Page::PayloadOverflow)
    }
}

impl fmt::Display for Page {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Page::TableLeaf => "TableLeaf",
            Page::TableInterior => "TableInterior",
            Page::IndexLeaf => "IndexLeaf",
            Page::IndexInterior => "IndexInterior",
            Page::Free => "Free",
            Page::PayloadOverflow => "PayloadOverflow",
        };
        write!(f, "{}", name)
    }
}

/// SQLite page header structure.
///
/// The page header is located at the beginning of each page and contains
/// metadata about the page's content and structure.
#[derive(Debug, Clone, PartialEq)]
pub struct PageHeader {
    /// The type of the page
    pub page_type: Page,
    /// Offset to the first freeblock within the page (0 if none)
    pub first_freeblock: u16,
    /// Number of cells (entries) on the page
    pub cell_count: u16,
    /// Offset to the start of cell content area
    pub cell_content_offset: u16,
    /// Number of fragmented free bytes within the cell content area
    pub fragmented_free_bytes: u8,
    /// Rightmost pointer for interior pages (None for leaf pages)
    pub rightmost_pointer: Option<u32>,
}

impl PageHeader {
    /// Create a new PageHeader with default values.
    ///
    /// # Returns
    /// * `PageHeader` - A new page header with default values
    pub fn new() -> Self {
        PageHeader {
            page_type: Page::Free,
            first_freeblock: 0,
            cell_count: 0,
            cell_content_offset: 0,
            fragmented_free_bytes: 0,
            rightmost_pointer: None,
        }
    }

    /// Calculate the total size of the page header in bytes.
    ///
    /// The header size varies depending on page type:
    /// - Leaf pages: 8 bytes
    /// - Interior pages: 12 bytes
    ///
    /// # Returns
    /// * `usize` - Size of the page header in bytes
    pub fn size(&self) -> usize {
        if self.page_type.is_leaf() {
            8
        } else {
            12
        }
    }

    /// Check if the page header is valid.
    ///
    /// Performs basic validation checks:
    /// 1. Cell content offset must be >= header size
    /// 2. Cell content offset must be <= page size (caller provides page size)
    /// 3. For interior pages, rightmost pointer must be Some
    ///
    /// # Arguments
    /// * `page_size` - The size of the page in bytes
    ///
    /// # Returns
    /// * `bool` - True if the header appears valid
    pub fn is_valid(&self, page_size: u16) -> bool {
        // Cell content offset must be at least the header size
        if self.cell_content_offset < self.size() as u16 {
            return false;
        }

        // Cell content offset must be within page bounds
        if self.cell_content_offset > page_size {
            return false;
        }

        // Interior pages must have a rightmost pointer
        if self.page_type.is_interior() && self.rightmost_pointer.is_none() {
            return false;
        }

        // Leaf pages should not have a rightmost pointer
        if self.page_type.is_leaf() && self.rightmost_pointer.is_some() {
            return false;
        }

        true
    }

    /// Get the rightmost pointer value, with a default for leaf pages.
    ///
    /// # Returns
    /// * `u32` - The rightmost pointer value, or 0 for leaf pages
    pub fn rightmost_pointer_or_zero(&self) -> u32 {
        self.rightmost_pointer.unwrap_or(0)
    }
}

impl Default for PageHeader {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Display for PageHeader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PageHeader {{ type: {}, freeblock: {}, cells: {}, content_offset: {}, fragmented: {}",
            self.page_type,
            self.first_freeblock,
            self.cell_count,
            self.cell_content_offset,
            self.fragmented_free_bytes
        )?;

        if let Some(ptr) = self.rightmost_pointer {
            write!(f, ", rightmost_ptr: {}", ptr)?;
        }

        write!(f, " }}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_page_from_byte() {
        assert_eq!(Page::from_byte(0x0D), Some(Page::TableLeaf));
        assert_eq!(Page::from_byte(0x05), Some(Page::TableInterior));
        assert_eq!(Page::from_byte(0x0A), Some(Page::IndexLeaf));
        assert_eq!(Page::from_byte(0x02), Some(Page::IndexInterior));
        assert_eq!(Page::from_byte(0x00), Some(Page::Free));
        assert_eq!(Page::from_byte(0xFF), None);
    }

    #[test]
    fn test_page_to_byte() {
        assert_eq!(Page::TableLeaf.to_byte(), 0x0D);
        assert_eq!(Page::TableInterior.to_byte(), 0x05);
        assert_eq!(Page::IndexLeaf.to_byte(), 0x0A);
        assert_eq!(Page::IndexInterior.to_byte(), 0x02);
        assert_eq!(Page::Free.to_byte(), 0x00);
        assert_eq!(Page::PayloadOverflow.to_byte(), 0x00);
    }

    #[test]
    fn test_page_properties() {
        let leaf = Page::TableLeaf;
        assert!(leaf.is_leaf());
        assert!(!leaf.is_interior());
        assert!(leaf.is_table());
        assert!(!leaf.is_index());
        assert!(!leaf.is_free());
        assert!(!leaf.is_payload_overflow());

        let interior = Page::TableInterior;
        assert!(!interior.is_leaf());
        assert!(interior.is_interior());
        assert!(interior.is_table());
        assert!(!interior.is_index());

        let free = Page::Free;
        assert!(free.is_free());
        assert!(!free.is_leaf());
        assert!(!free.is_interior());

        let overflow = Page::PayloadOverflow;
        assert!(overflow.is_payload_overflow());
    }

    #[test]
    fn test_page_display() {
        assert_eq!(Page::TableLeaf.to_string(), "TableLeaf");
        assert_eq!(Page::Free.to_string(), "Free");
    }

    #[test]
    fn test_page_header_new() {
        let header = PageHeader::new();
        assert_eq!(header.page_type, Page::Free);
        assert_eq!(header.first_freeblock, 0);
        assert_eq!(header.cell_count, 0);
        assert_eq!(header.cell_content_offset, 0);
        assert_eq!(header.fragmented_free_bytes, 0);
        assert_eq!(header.rightmost_pointer, None);
    }

    #[test]
    fn test_page_header_size() {
        let mut header = PageHeader::new();
        
        header.page_type = Page::TableLeaf;
        assert_eq!(header.size(), 8);
        
        header.page_type = Page::TableInterior;
        assert_eq!(header.size(), 12);
    }

    #[test]
    fn test_page_header_is_valid() {
        let mut header = PageHeader::new();
        let page_size = 4096;
        
        // Test leaf page
        header.page_type = Page::TableLeaf;
        header.cell_content_offset = 100;
        header.rightmost_pointer = None;
        assert!(header.is_valid(page_size));
        
        // Test interior page
        header.page_type = Page::TableInterior;
        header.rightmost_pointer = Some(123);
        assert!(header.is_valid(page_size));
        
        // Invalid: content offset too small
        header.cell_content_offset = 5;
        assert!(!header.is_valid(page_size));
        
        // Invalid: content offset too large
        header.cell_content_offset = 5000;
        assert!(!header.is_valid(page_size));
        
        // Invalid: interior page without rightmost pointer
        header.page_type = Page::TableInterior;
        header.cell_content_offset = 100;
        header.rightmost_pointer = None;
        assert!(!header.is_valid(page_size));
        
        // Invalid: leaf page with rightmost pointer
        header.page_type = Page::TableLeaf;
        header.rightmost_pointer = Some(123);
        assert!(!header.is_valid(page_size));
    }

    #[test]
    fn test_page_header_rightmost_pointer_or_zero() {
        let mut header = PageHeader::new();
        
        header.rightmost_pointer = Some(12345);
        assert_eq!(header.rightmost_pointer_or_zero(), 12345);
        
        header.rightmost_pointer = None;
        assert_eq!(header.rightmost_pointer_or_zero(), 0);
    }

    #[test]
    fn test_page_header_display() {
        let header = PageHeader {
            page_type: Page::TableLeaf,
            first_freeblock: 100,
            cell_count: 5,
            cell_content_offset: 200,
            fragmented_free_bytes: 3,
            rightmost_pointer: None,
        };
        
        let display = header.to_string();
        assert!(display.contains("TableLeaf"));
        assert!(display.contains("freeblock: 100"));
        assert!(display.contains("cells: 5"));
        assert!(display.contains("content_offset: 200"));
        assert!(display.contains("fragmented: 3"));
        assert!(!display.contains("rightmost_ptr"));
        
        let header_with_ptr = PageHeader {
            page_type: Page::TableInterior,
            first_freeblock: 150,
            cell_count: 3,
            cell_content_offset: 300,
            fragmented_free_bytes: 0,
            rightmost_pointer: Some(45678),
        };
        
        let display_with_ptr = header_with_ptr.to_string();
        assert!(display_with_ptr.contains("rightmost_ptr: 45678"));
    }
}
