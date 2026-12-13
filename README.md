# BASS — Basic Static Analysis Tool

[![Python 3.8+](https://img.shields.io/badge/python-3.8%2B-blue.svg)](https://www.python.org/downloads/)
[![Domain: Static Malware Analysis](https://img.shields.io/badge/domain-static%20analysis-darkred.svg)](#features)
[![Tests: unittest](https://img.shields.io/badge/tests-unittest-brightgreen.svg)](#running-tests)

**BASS** (*Basic Static Analysis*) is a modular Python CLI tool for triage-level static inspection of unknown files without executing them. Given a batch of mixed files, BASS identifies true file formats from magic bytes, flags extension spoofing, inspects Windows PE binaries for packing and network indicators, checks Office documents for encryption and VBA/XLM macros, scans PDFs for encryption and embedded IOCs, detects password-protected archives, and generates a single combined Bootstrap 5 HTML report.

Originally built as a fourth-year undergraduate security course project (**CS 48008**) and subsequently refactored with automated tests and bug fixes for public release, BASS demonstrates clean object-oriented design applied to security tooling.

---

## Features

- **Magic-Byte File Identification & Extension Spoofing Detection (`file.py`)**
  - Resolves true file types using `libmagic` (`python-magic`) with multi-layer MIME/extension resolution (`mimetypes`, OOXML-over-ZIP inspection, CDFV2 encrypted-Office handling, and generic binary/source guards).
  - Flags mismatches between declared file extensions and magic-byte types (e.g., a PDF disguised as `.jpg`).
- **Windows PE Executable Analysis (`pe_file.py`)**
  - Parses PE headers via `pefile`: architecture (`x86`/`x64`), file size, UTC compile timestamp, imported DLLs, and section tables (`virtual_size`, `raw_size`, per-section Shannon entropy).
  - **Packer Detection**: combines section and data signature matching (**UPX**, **ASPack**, **MPRESS**, **NeoLite**, **PECompact**, **FSG**, **Petite**, **Themida**, **Armadillo**, **NsPack**, **PELock**) with behavioral heuristics (entry-point entropy `> 7.0`, any section entropy `> 7.2`, and writable-and-executable `W^X` entry-point sections).
  - **Network IOC Extraction**: extracts printable ASCII strings (using `strings` if available on `PATH`, with a regex-based pure-Python fallback) to surface URLs, `ipaddress`-validated IPv4/IPv6 addresses, and `tldextract`-validated domain names.
- **Office Document Analysis (`office_file.py`)**
  - Supports legacy OLE (`.doc`, `.xls`, `.ppt`), OOXML (`.docx`, `.xlsx`, `.pptx`), and OpenDocument (`.odt`, `.ods`, `.odp`).
  - Detects encryption (`msoffcrypto-tool`, `olefile` `EncryptedSummary`/`EncryptionInfo`/`FibBase.fEncrypted`, and OOXML ZIP stream checks) and VBA/XLM macros (`oletools.olevba`).
  - Extracts document language metadata and estimates or reads page/slide/sheet counts.
- **PDF Analysis (`pdf_file.py`)**
  - Detects encrypted/password-protected PDFs via `PyPDF2`.
  - Extracts text from unencrypted PDFs and parses embedded URLs, validated IP addresses, and domains.
- **Compressed Archive Analysis (`compressed_file.py`)**
  - Recognizes common archive formats (`.zip`, `.7z`, `.rar`, `.tar`, `.gz`, `.bz2`, `.xz`, `.zst`, `.cab`, etc.).
  - Checks password protection for `.zip` (encryption flag bits), `.7z` (`py7zr` stream inspection), and `.rar` (`rarfile`).
- **Combined HTML & Console Reporting (`main.py`)**
  - Prints a concise triage summary per file and renders an HTML-escaped Bootstrap 5 report (`analysis_report.html` by default, or a custom `-o` path).

---

## Architecture

BASS uses a **Factory** (`open_file()`) paired with a polymorphic `File` class hierarchy so the CLI pipeline (`analyze_file()` -> console + HTML renderer) handles heterogeneous file types uniformly:

```mermaid
flowchart LR
    CLI["main.py (CLI)"] --> Factory["open_file()"]
    Factory --> Base["File (file.py)"]
    Base --> PE["PEFile (pe_file.py)"]
    Base --> Office["OfficeFile (office_file.py)"]
    Base --> PDF["PDFFile (pdf_file.py)"]
    Base --> Zip["CompressedFile (compressed_file.py)"]
    PE & Office & PDF & Zip --> Analyze["analyze_file()"]
    Analyze --> Console["Console Summary"]
    Analyze --> HTML["HTML Report (Bootstrap 5)"]
```

---

## Installation

### Prerequisites

- **Python 3.8+**
- **System `libmagic`** (Linux/macOS only — Windows installs `python-magic-bin` automatically):
  - **Ubuntu/Debian**: `sudo apt-get install libmagic1`
  - **macOS**: `brew install libmagic`
- *(Optional)* `unrar` or `bsdtar` on `PATH` for inspecting `.rar` archives, and GNU/Sysinternals `strings` for external string extraction (falls back to pure Python automatically).

### Setup

```bash
git clone https://github.com/<your-username>/basic-static-analysis-bass.git
cd basic-static-analysis-bass

python -m venv .venv
# Windows (PowerShell)
.\.venv\Scripts\Activate.ps1
# Linux / macOS
source .venv/bin/activate

pip install -r requirements.txt
```

---

## Usage

Analyze one or more files:

```bash
python main.py <file1> [<file2> ...]
```

### CLI Options

| Flag | Description |
| :--- | :--- |
| `-o`, `--output PATH` | Custom HTML report file path or output directory (defaults to `analysis_report.html` beside the first valid file). |
| `--no-html` | Print console summary only without generating an HTML report. |

### Examples

```bash
# Analyze a mixed batch and write a custom HTML report
python main.py pe/packed/upx_rufus.exe pdfs/plain.pdf archives/password_protected.zip office/sample1.docx -o report.html

# Console-only quick triage
python main.py --no-html pe/packed/neolite_procdump.exe office/sample1.doc
```

### Sample Console Output

```text
Processing: File: pe/packed/upx_rufus.exe, MIME Type: application/x-dosexec, Description: PE32 executable (GUI) Intel 80386 (stripped to external PDB), for MS Windows, UPX compressed, Declared Extension: .exe, Actual Extension: .exe, Compressed: False
  PE Architecture: x86
  PE Entropy: 7.95
  PE Packed: True (Packer: UPX, Reason: Section name matches known packer signature: UPX)
  PE URLs: ['http://crl.comodoca.com/COMODOCodeSigningCA2.crl0r', ...]
  PE Domains: ['3n.tv', 'ClI.tz', 'OS.Bn', 'crl.comodoca.com', 'crl.usertrust.com', ...]
  PE IPs: ['6.0.0.0']
Processing: File: pdfs/plain.pdf, MIME Type: application/pdf, Description: PDF document, version 1.5, Declared Extension: .pdf, Actual Extension: .pdf, Compressed: False
  PDF Password Protected: False
  PDF Extracted Text Length: 28194 chars
  PDF URLs: []
  PDF IP Addresses: []
  PDF Domains: []
Processing: File: archives/password_protected.zip, MIME Type: application/zip, Description: Zip archive data, at least v2.0 to extract, Declared Extension: .zip, Actual Extension: .zip, Compressed: True
  Compressed Archive (.zip) - Password Protected: True
Processing: File: office/sample1.docx, MIME Type: application/vnd.openxmlformats-officedocument.wordprocessingml.document, Description: Microsoft Word 2007+, Declared Extension: .docx, Actual Extension: .docx, Compressed: False
  Office Metadata: {'language': 'en-US', 'pages': 2, 'encrypted': False, 'macros': False, 'password_protected': False}
```

---

## Design Notes & Limitations

- **Static triage only**: BASS never executes binaries, macros, or embedded scripts; all inspection is header-, stream-, and string-based.
- **Regex IOC noise**: Dotted version strings inside PE manifests (e.g., `6.0.0.0`) match IPv4 syntax, and high-entropy packed binaries can produce short printable byte sequences that match valid ccTLDs (e.g., `3n.tv` in UPX-compressed data).
- **UTF-16LE strings**: The built-in pure-Python fallback extracts 4+ byte printable ASCII sequences; binaries storing indicators exclusively in UTF-16LE require an external `strings` tool or future wide-string support.
- **Heuristic page counts**: Legacy binary `.doc`/`.xls`/`.ppt` page counts fall back to stream-size or record heuristics when `SummaryInformation` page count metadata is absent.

---

## Project Structure

```text
basic-static-analysis-bass/
├── main.py                # CLI entry point, open_file() factory, and HTML report generator
├── file.py                # Base File class (libmagic MIME & extension resolution)
├── pe_file.py             # PE header parsing, Shannon entropy, packer detection, network IOCs
├── office_file.py         # Office encryption, macro detection, metadata, page counting
├── pdf_file.py            # PDF encryption check, text & IOC extraction
├── compressed_file.py     # ZIP / 7z / RAR password-protection checks
├── tests/
│   └── test_analyzer.py   # Unit tests covering all analyzers, edge cases, and CLI output
├── archives/              # Sample plain & password-protected archives (.zip, .7z, .rar)
├── office/                # Sample Office documents (.doc, .docx, .xls)
├── pdfs/                  # Sample plain & encrypted PDFs
├── pe/                    # Sample packed & unpacked Windows PE binaries
├── requirements.txt       # Python dependencies
├── .gitignore
└── README.md
```

---

## Running Tests

```bash
python -m unittest discover -s tests -v
```

The test suite includes 11 unit tests covering archive password checks, PDF analysis, extension-mismatch detection, Office encryption and macro analysis (including dynamic `msoffcrypto` encryption fixtures), PE header/packer detection (UPX, NeoLite, corrupt PE handling), and CLI/HTML output. Sample-dependent checks automatically skip if local sample directories are omitted.

---

## Future Improvements

- **JSON / SARIF Export**: structured machine-readable output for CI/CD or SIEM pipelines.
- **Cryptographic Hashes & ImpHash**: compute MD5, SHA-256, and PE import hashes alongside optional threat-intel lookups.
- **YARA Rule Scanning**: match custom YARA signatures against PE binaries, scripts, and documents.
- **UTF-16LE String Extraction & Recursive Archives**: extract wide strings from Windows binaries and inspect files inside unencrypted archives.
