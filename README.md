<p align="center">
  <img src="https://img.shields.io/badge/status-active-success?style=for-the-badge" alt="Status">
  <img src="https://img.shields.io/badge/license-MIT-blue?style=for-the-badge" alt="License">
  <img src="https://img.shields.io/badge/stars-potential-gold?style=for-the-badge" alt="Stars">
</p>

<h1 align="center">⚡ PageReaper ⚡</h1>
<p align="center"><i>Forensically recover deleted SQLite rows and schema history from unallocated pages, WAL files, and corrupted databases</i></p>

---

## ✨ Why This Exists

Every SQLite forensics investigator knows the sinking feeling: the suspect's database is partially corrupted, rows have been deleted, and the WAL file holds secrets that standard tools won't touch. Commercial suites are expensive, hex editors are painfully manual, and `sqlite3_analyzer` only sees what the database wants you to see. **PageReaper** digs into the raw bytes—unallocated pages, slack space, overflow chains, and Write-Ahead Log frames—to reconstruct deleted rows, historical schemas, and index fragments, outputting everything as a diff-able CSV with per-cell confidence scores. It's the scalpel you've been waiting for.

## 🎯 Features

- **Unallocated Page Scanner**: Finds pages not linked in the main b-tree, applying heuristic reconstruction for corrupted headers.
- **WAL Mode Support**: Parses committed and rolled-back transactions from Write-Ahead Log files to recover historical data.
- **Schema History Recovery**: Extracts remnants of `sqlite_schema` and tracks schema changes from WAL frames.
- **Confidence Scoring**: Each recovered cell gets a 0.0–1.0 confidence score based on checksum validation, pattern matching, and structural consistency.
- **Overflow Page Handling**: Follows overflow chains to reconstruct large values (BLOBs, long text).
- **Diff-Able CSV Export**: Clean, columnar CSV output that works with `diff`, `git diff`, or any line-by-line comparison tool.
- **Heuristic Engine**: Configurable aggression level for page reconstruction when headers are damaged or missing.
- **Verbose Logging**: Detailed progress and error messages printed to stderr for forensic audit trails.

## 📦 Installation

### Prerequisites
- Rust 1.70+ (install via [rustup](https://rustup.rs/))
- A SQLite database file (`.db`, `.sqlite`, `.sqlite3`)

### Quick Install
```bash
cargo install pagereaper
```

### From Source
```bash
git clone https://github.com/your-org/pagereaper.git
cd pagereaper
cargo build --release
# Binary at target/release/pagereaper
```

## 🚀 Quick Start
```bash
# Recover deleted rows from a database and save to CSV
pagereaper suspect.db --output recovered.csv
```

## 📖 Usage
```bash
# Basic recovery with verbose logging
pagereaper evidence.db --verbose

# Include WAL file for historical data recovery
pagereaper app.db --wal app.db-wal --output full_recovery.csv

# Aggressive heuristic reconstruction (for heavily corrupted files)
pagereaper corrupted.db --heuristic-aggression 3 --output recovered.csv

# Recover specific table only (useful for targeted investigations)
pagereaper target.db --table users --output users_recovered.csv
```

## 🏗️ Architecture

PageReaper is built in Rust with a modular design:

- **`parser/`**: Low-level page, WAL, and schema parsers. `page.rs` handles hex-level page type detection and cell pointer parsing; `wal.rs` reads frame headers and checksums; `schema.rs` recovers table schemas from live and unallocated pages.
- **`recovery/`**: The recovery engine (`engine.rs`) scans unallocated pages, reconstructs rows from cell payloads, and applies heuristics (`heuristics.rs`) for corrupted data. `confidence.rs` computes per-cell scores.
- **`output/`**: `csv_writer.rs` formats recovered rows into diff-able CSV with confidence columns.
- **`models/`**: Data structures for pages, cells, schema definitions, and recovered rows.
- **`utils/`**: Varint parsing (`varint.rs`) and hex dump formatting (`hex_dump.rs`) for debugging.

## 📚 API Reference

### `RecoveryEngine`
The core orchestrator. Instantiate with a `PageParser` and optional `WalParser`, then call `recover_rows(schema)` to get recovered rows.

### `HeuristicsEngine`
Controls page reconstruction aggression (levels 0–3). Higher levels use pattern matching and statistical analysis to guess column types and cell boundaries.

### `ConfidenceScorer`
Assigns scores per column:
- **1.0**: Perfect checksum, valid type affinity
- **0.5–0.9**: Pattern match with plausible structure
- **0.0–0.4**: Reconstructed with high uncertainty

### `CsvWriter`
Outputs columns: `table_name`, `rowid`, `col_1`, `col_1_confidence`, `col_2`, `col_2_confidence`, ...

## 🤝 Contributing

Contributions are welcome! Please see [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines. This project follows the [Rust Code of Conduct](https://www.rust-lang.org/policies/code-of-conduct).

## 📄 License

MIT © 2025

---

<p align="center">
  <sub>Built with ❤️ by an autonomous AI software factory</sub>
</p>
