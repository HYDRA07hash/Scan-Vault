# ScanVault — Multi-Document Malware Analysis Toolkit

A full-stack web application for static analysis of **PDF**, **DOCX**, **DOCM**, **XLSX**, **XLSM**, and **OLE/CFBF** files, built for SOC analysts, incident responders, and cybersecurity students. Inspired by VirusTotal's UI/UX design.

---

## Features

- **Real static analysis** — no sandbox execution needed.
- **Future-Proof Document Dispatcher** — parses magic bytes and ZIP index maps to classify files into PDF, DOCX, DOCM, XLSX, XLSM, and OLE.
- **OLE CFBF Directory Parser** — custom binary directories parser extracting UTF-16LE entry names. Accurately flags `encrypted: True` if `EncryptedPackage`/`EncryptionInfo` are found, preventing incorrect classifications.
- **ZIP Bomb Defense** — flags and aborts files if uncompressed size > 100MB, file count > 5000, or ratio > 100.
- **VBA Macro Auto-Execution Scan** — identifies triggers executing macros immediately on document load (`AutoOpen`, `Workbook_Open`, etc.) and adds a heavy +25 risk points.
- **DDE Execution Detections** — scans XML resources and macros for DDE attack markers (`DDEAUTO`, command shells).
- **Embedded Active Content & Archives** — scans OLE/ZIP sub-files for scripts, executables, double extensions (e.g. `invoice.pdf.exe`), and nested archives without recursively unzipping.
- **Resource Limit Hardening** — skips XML files > 5MB, halts after 1000 XMLs, and enforces a 10MB macro string cap, explicitly returning truncation reasons.
- **Internal Timeout Protection** — halts analysis after 10 seconds, returning partial findings safely with a `"timeout"` truncation flag.
- **API Schema Versioning** — returns `"schema_version": "2.0"` for all documents.
- **Analysis Statistics** — counts files processed, XML parsed, embedded objects, and macro streams.
- **Shannon Entropy Analysis** — calculates Shannon entropy on PDF streams, macro bins, and OLE streams.
- **Rate Limiting** — caps analyze uploads to 10 per minute per IP address.
- **Metadata extraction** — harvests properties (creator, modified users, company, timestamps) in a namespace-aware XML reader.
- **IOC extraction** — ReDoS-safe extraction of URLs, IP addresses, and email addresses with word-boundary checks protecting against false alarms on academic links.
- **Risk scoring & Verdicts** — 0–100 score mapped to deterministic verdicts (`Low`, `Medium`, `High`, `Critical`).
- **Report listing history** — paginated report history sorting saved JSON reports.
- **Uptime & Uploader Health** — reports server uptime and free space remaining on both reports and uploads directories.
- **Hash computation** — MD5, SHA-1, SHA-256 for all processed formats.

---

## System Architecture & Pipeline Flow

ScanVault implements a non-executing, secure static analysis pipeline with limit enforcement and execution timeout tracking:

```mermaid
graph TD
    A[User Uploads File] --> B[routes.py: API Endpoint]
    B --> C{validate_magic_bytes}
    C -- Fails --> D[Return HTTP 400 Error]
    C -- Passes --> E[dispatcher.py: run_full_analysis]
    E --> F{detect_document_type}
    
    F -- PDF --> G[pdf.py: Sequential Analyzer]
    F -- OLE / ZIP Office --> H[office.py: Zip & OLE Analyzer]
    F -- UNKNOWN --> I[Return HTTP 400 Unsupported Format]
    
    G --> J{Timeout Check < 10s}
    H --> J
    
    J -- Exceeded --> K[Truncate Results & Add 'timeout' flag]
    J -- Safe --> L[Extract Hashes, Metadata, Relations, Macros, & IOCs]
    
    K --> M[scoring.py: Combined Verdict Mapping]
    L --> M
    
    M --> N[Save JSON report to storage]
    N --> O[Return JSON response 2.0 to UI]
```

---

## Project Structure

```
pdfscan/
├── app.py                      # Standalone entry point (imports from pdfscan_core)
├── requirements.txt            # Python dependencies with pinned versions
├── Procfile                    # For Heroku/Render deployment
├── Dockerfile                  # For Docker deployment
├── docker-compose.yml          # For local Docker development
├── .env                        # Local environment file (loaded on startup)
├── .env.example                # Example environment template
├── CHANGELOG.md                # Detailed list of improvements
├── templates/
│   └── index.html              # Full frontend UI (ScanVault Theme)
├── pdfscan_core/               # Modular application core package
│   ├── __init__.py             # Flask App Factory (create_app())
│   ├── config.py               # Env configuration loader
│   ├── logging_config.py       # Rotating logging setup
│   ├── utils.py                # File validation/hashes helpers
│   ├── routes.py               # Flask routes blueprint
│   ├── cleanup.py              # Startup uploads cleanup task
│   └── analyzer/               # PDF & Office static analysis pipeline
│       ├── __init__.py         # Dispatcher & internal timeout orchestrator
│       ├── hashes.py           # Shared hash utility (MD5, SHA1, SHA256)
│       ├── entropy.py          # Shannon entropy calculations
│       ├── metadata.py         # PDF metadata, page counts, linearization
│       ├── objects.py          # PDF object count, hex decoding, zip-bomb cap
│       ├── xref.py             # PDF Xref table anomalies
│       ├── iocs.py             # PDF IOC regex extractors
│       ├── signatures.py       # PDF Keywords, CVEs, obfuscation JS checks
│       ├── scoring.py          # PDF Risk scoring and verdict logic
│       ├── office.py           # Office main analyzer & zip bomb checks
│       ├── office_metadata.py  # Office core/app metadata reader
│       ├── office_relationships.py # Office relationship & template injection parser
│       ├── office_macros.py    # Office VBA extractor, triggers, signatures
│       ├── office_iocs.py      # Office IOC scanner & XML parsing limits
│       └── office_entropy.py   # Office embedded objects entropy analyzer
└── tests/                      # Pytest unit and integration tests
```

---

## Local Setup (Python)

### Prerequisites
- Python 3.11 or higher
- pip

### Steps

```bash
# 1. CD to the project folder
cd pdfscan

# 2. Create virtual environment
python -m venv venv

# Activate on Windows:
venv\Scripts\activate

# Activate on Mac/Linux:
source venv/bin/activate

# 3. Install dependencies
pip install -r requirements.txt

# 4. Copy environmental template
copy .env.example .env

# 5. Run the app
python app.py

# 6. Open in browser
# http://localhost:5000
```

---

## Running Tests

Verify application controls and parsing pipelines using `pytest`:

```bash
# Run all tests
pytest

# Run tests with verbose output
pytest -v
```

---

## Local Setup (Docker)

```bash
# Build and run with Docker Compose
docker-compose up --build

# Or with plain Docker:
docker build -t scanvault .
docker run -p 5000:5000 scanvault

# Open http://localhost:5000
```

---

## API Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET`  | `/` | Main web UI |
| `POST` | `/api/analyze` | Upload and analyze a document |
| `GET`  | `/api/reports` | Get a paginated list of saved JSON reports |
| `GET`  | `/api/report/<filename>` | Serves a specific JSON report |
| `GET`  | `/api/health` | Health check (uptime, disk usage details) |

### POST /api/analyze

**Request:** `multipart/form-data` with field `file` containing the document.

**Response (JSON):**
```json
{
  "document_type": "DOCM",
  "schema_version": "2.0",
  "hashes": {
    "md5": "a3f8c9b2...",
    "sha1": "...",
    "sha256": "..."
  },
  "metadata": {
    "author": "Attacker",
    "last_modified_by": "Modified User",
    "created": "2026-06-25T09:00:00Z",
    "modified": "2026-06-25T09:10:00Z",
    "application": "Microsoft Office Word",
    "company": "Company Name",
    "title": "Document Title",
    "subject": "Forensic Subject"
  },
  "iocs": {
    "urls": [{"url": "http://malicious.org/payload", "risk": "danger"}],
    "ips": ["192.168.1.1"],
    "emails": ["support@attacker.org"]
  },
  "signature_matches": ["powershell -enc", "WScript.Shell"],
  "auto_execution_triggers": ["Document_Open"],
  "embedded_archives": ["subfile.zip"],
  "suspicious_embedded_filenames": ["payload.exe"],
  "dde_indicators": ["DDEAUTO"],
  "high_entropy_objects": [{"name": "payload.exe", "entropy": 7.85}],
  "analysis_truncated": false,
  "truncation_reason": [],
  "risk_score": 75,
  "verdict": "High",
  "analysis_stats": {
    "files_processed": 42,
    "xml_files_processed": 12,
    "embedded_objects": 2,
    "macro_streams": 1
  }
}
```

---

## Disclaimer

This tool performs **static analysis only** — uploaded files are never executed. It is intended for educational and defensive security purposes. Always analyze suspicious files in isolated, controlled environments.
