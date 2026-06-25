# Changelog

All notable changes to the **PDFScan** project are documented in this file.

## [2.0.0] - 2026-06-25

### Added
- **Multi-Document Analysis Dispatcher**: Added capability to dynamically classify and route **PDF**, **DOCX**, **DOCM**, **XLSX**, **XLSM**, and **OLE/CFBF** documents.
- **OLE Directory Entry Parser**: Custom CFBF stream enumerator identifying nested objects like `EncryptedPackage` / `EncryptionInfo` without using third-party libraries.
- **ZIP Bomb Defense**: Aborts parsing if archive uncompressed size > 100MB, file count > 5000, or ratio > 100.
- **VBA Macro Trigger Detection**: Identifies execution triggers (`AutoOpen`, `Workbook_Open`, etc.) inside macro binaries.
- **DDE Attack Scanner**: DDE trigger parsing across XML properties and VBA codes.
- **Embedded Active Content Scanner**: Identifies dangerous nested extensions (.exe, .js, .vbs) and double extensions.
- **XML Parsing Hardening**: Enforces XML bounds (skips XML files > 5MB, halts after 1000 XMLs).
- **Internal Timeout Protection**: Stops analysis after 10.0 seconds, returning partial findings.
- **Schema Versioning & Statistics**: Unified version 2.0 response with files processed metrics.
- **Expanded Test Coverage**: Added 37 new tests validating the dispatcher, OLE structures, XML limits, and backward compatibility.

### Changed
- **Config & Magic Bytes**: Allowed extensions list dynamically accepts `docx`, `docm`, `xlsx`, `xlsm` and checks ZIP/OLE headers.

## [1.1.0] - 2026-06-22

### Added
- **Shannon Entropy Analysis**: Added a module (`pdfscan_core/analyzer/entropy.py`) calculating Shannon entropy on PDF streams. Streams with entropy > `7.0` are reported and add +10 points to the risk score (factor: `"High-entropy stream (possible packed payload)"`).
- **Hex Stream Decoding**: Added a decoding module in (`pdfscan_core/analyzer/objects.py`) to identify, decode (`/ASCIIHexDecode` and `/AHx` filters), and inspect hex-encoded streams for hidden payloads.
- **Xref Anomalies Detection**: Added an xref parser (`pdfscan_core/analyzer/xref.py`) to detect multiple xref tables (common in incremental update exploits) and out-of-bounds object offsets.
- **PDF Linearization**: Added a check in (`pdfscan_core/analyzer/metadata.py`) looking for the `/Linearized` dictionary in the first 1KB of files.
- **Zip-Bomb Protection**: Implemented a 5MB decompression limit on all stream extraction tasks using `zlib.decompressobj()`. Discards output and logs a warning on overflow.
- **Structured Logging**: Configured a `RotatingFileHandler` writing up to 10MB logs to `logs/pdfscan.log` with stdout streaming.
- **Automatic Uploads Cleanup**: Implemented a startup garbage-collector task in (`pdfscan_core/cleanup.py`) that deletes uploads older than 1 hour.
- **Reports Listing API**: Implemented a paginated history endpoint `GET /api/reports` sorted by timestamp descending.
- **Health Check Details**: Expanded `GET /api/health` to return app uptime and free space remaining on both reports and uploads disks.
- **Comprehensive Testing Suite**: Added a full test suite with unit tests and route integration tests verifying security controls and scanner components under `tests/`.

### Changed
- **Package Refactoring**: Refactored the single-file `app.py` architecture into a clean, modular Python package (`pdfscan_core/`) while providing a minimal root `app.py` fallback importing from the package.
- **Security Hardening**:
  - **Path Traversal Rejection**: Strict validation in `/api/report/<filename>` rejecting filenames containing `..`, `/`, `\`, or lacking `.json` extension.
  - **CORS Config**: Replaced wide-open CORS wildcard config with origins list configuration loaded from the environment.
  - **Rate Limiting**: Configured `Flask-Limiter` to cap scan uploads at 10 per minute per IP address.
  - **Information Disclosure Fix**: Caught all routes exceptions, logging details server-side while returning generic safe messages to clients.
  - **Magic Bytes Validation**: Integrated a pre-disk check validating that uploads start with the standard `b'%PDF-'` sequence.
  - **ReDoS Protection**: Simplified the regexes (specifically URLs patterns and XObject counts) to prevent potential ReDoS exploits.
  - **Uptime Tracking**: Implemented cross-platform analysis timeouts (using `concurrent.futures`) compatible with Windows hosts.
- **Page Count Fix**: Upgraded page count detection logic from `rb'/Type\s*/Page[^s]'` to `rb'/Type\s*/Page\b'` to prevent counting `/Pages` catalog node elements.
- **Requirements Update**: Pinned dependencies to specific versions and added new packages (`flask-limiter`, `python-dotenv`, `pytest`).
